"""Regression tests covering all P0, P1, and P2 findings from the Gemini Carbon review."""
import base64
import hashlib
import http.client
import io
import json
import pathlib
import socket
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import zipfile
import zlib

from client import gpu_mcp_client as client_mod
from gpu_mcp import ALL_MODULES
from gpu_mcp.capacity import ResourceScheduler
from gpu_mcp.config import ConfigStore
from gpu_mcp.engines.blender import BlenderEngine
from gpu_mcp.engines.comfyui import ComfyEngine
from gpu_mcp.engines.godot import GodotEngine
from gpu_mcp.engines.unity import QUALIFIED_BY_NAME, UnityEngine, _validate_qualified_args
from gpu_mcp.engines.unreal import UnrealEngine
from gpu_mcp.engines.vroid import VroidEngine
from gpu_mcp.jobs import ArtifactStore, JobStore
from gpu_mcp.network import PeerAuthenticator, TailscaleCache
from gpu_mcp.privacy import (
    redact_json,
    redact_text,
    strip_jpeg_metadata,
    strip_png_metadata,
    strip_webp_metadata,
)
from gpu_mcp.runtime import GpuMcpRuntime
from gpu_mcp.server import GpuMcpServer, _ThreadingServer, make_remote_handler
from gpu_mcp.sync import SyncManager
from gpu_mcp import workspace as ws_mod
from tests.test_privacy import _png_chunk, _sample_png_with_metadata


class _NoopGuard:
    def ready(self, engine, *, force=False):
        return True

    def require(self, engine):
        return None


def _sample_png_with_srgb():
    sig = b'\x89PNG\r\n\x1a\n'
    ihdr = _png_chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 2, 0, 0, 0))
    srgb = _png_chunk(b'sRGB', b'\x00')
    gama = _png_chunk(b'gAMA', struct.pack('>I', 45455))
    text = _png_chunk(b'tEXt', b'Author\x00SECRET-RTX-5090')
    idat = _png_chunk(b'IDAT', zlib.compress(b'\x00\x00\xff\x00'))
    iend = _png_chunk(b'IEND', b'')
    return sig + ihdr + srgb + gama + text + idat + iend


def _sample_jpeg_with_exif():
    # Minimal valid JPEG stream with APP1 (EXIF), COM comment, DQT, SOF0, SOS + scan data + EOI
    app1_body = b'Exif\x00\x00Host=DESKTOP-SECRET'
    com_body = b'Created on RTX 5090 D'
    dqt_body = b'\x00' + b'\x10' * 64
    sof0_body = struct.pack('>BHHB', 8, 1, 1, 1) + b'\x01\x11\x00'
    sos_body = b'\x01\x01\x00\x00\x3f\x00'
    scan_data = b'\x12\x34\x56'
    return (
        b'\xff\xd8'
        + b'\xff\xe1' + struct.pack('>H', len(app1_body) + 2) + app1_body
        + b'\xff\xfe' + struct.pack('>H', len(com_body) + 2) + com_body
        + b'\xff\xdb' + struct.pack('>H', len(dqt_body) + 2) + dqt_body
        + b'\xff\xc0' + struct.pack('>H', len(sof0_body) + 2) + sof0_body
        + b'\xff\xda' + struct.pack('>H', len(sos_body) + 2) + sos_body
        + scan_data
        + b'\xff\xd9'
    )


def _sample_webp_with_exif():
    vp8_payload = b'\x30\x01\x00\x9d\x01\x2a\x01\x00\x01\x00'  # 10 bytes (even)
    exif_payload = b'Exif\x00\x00RTX5090SECRET'  # 19 bytes (odd -> 1 pad byte)
    chunks = (
        b'VP8 ' + struct.pack('<I', len(vp8_payload)) + vp8_payload
        + b'EXIF' + struct.pack('<I', len(exif_payload)) + exif_payload + b'\x00'
    )
    return b'RIFF' + struct.pack('<I', 4 + len(chunks)) + b'WEBP' + chunks


def _minimal_vrm_bytes():
    meta = {
        'asset': {'version': '2.0'},
        'extensions': {
            'VRMC_vrm': {
                'specVersion': '1.0',
                'meta': {'name': 'Demo', 'authors': ['Author']},
            }
        },
    }
    raw_json = json.dumps(meta, separators=(',', ':')).encode('utf-8')
    pad = (-len(raw_json)) % 4
    json_chunk = raw_json + b' ' * pad
    total = 12 + 8 + len(json_chunk)
    return b'glTF' + struct.pack('<III', 2, total, len(json_chunk)) + b'JSON' + json_chunk


class TestCarbonRegressions(unittest.TestCase):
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
        self.ws = ws_mod.WorkspaceManager(self.store, self.sched)
        self.sync = SyncManager(self.store.data_dir, self.ws, self.sched)
        self.jobs = JobStore(self.store.data_dir)
        self.arts = ArtifactStore(self.store.data_dir)
        self.peer_a = {'id': 'peer-a', 'allow_scripts': True, 'allowed_modules': list(ALL_MODULES)}
        self.peer_b = {'id': 'peer-b', 'allow_scripts': False, 'allowed_modules': list(ALL_MODULES)}

    def tearDown(self):
        self.tmp.cleanup()

    # --- P0-1: Blender persistent daemon delivers artifacts for Job 2+ ---
    def test_p0_1_blender_persistent_daemon_multi_job_artifacts(self):
        fake_exe = self.base / 'blender-local-gpu.exe'
        fake_exe.write_bytes(b'MZ')
        self.store.update_engines({'blender_executable': str(fake_exe)})

        spawned = []

        class FakeBlenderDaemon:
            def __init__(self, args, cwd, log_path, env=None, **kw):
                self.settings_path = pathlib.Path(args[-1])
                self.alive = True
                self.stop_event = threading.Event()
                spawned.append(self)
                self._thread = threading.Thread(target=self._loop, daemon=True)
                self._thread.start()

            def _loop(self):
                settings = json.loads(self.settings_path.read_text(encoding='utf-8'))
                spool = pathlib.Path(settings['spool'])
                default_out = pathlib.Path(settings['outputs'])
                (spool / 'ready.json').write_text('{"ready":true}', encoding='utf-8')
                while not self.stop_event.is_set():
                    for req_file in sorted(spool.glob('*.request.json')):
                        job_id = req_file.name.split('.')[0]
                        req = json.loads(req_file.read_text(encoding='utf-8'))
                        req_file.unlink(missing_ok=True)
                        out_dir = pathlib.Path(req.get('output_dir') or default_out)
                        out_dir.mkdir(parents=True, exist_ok=True)
                        png = _sample_png_with_metadata()
                        (out_dir / f'{job_id}.png').write_bytes(png)
                        resp = {'ok': True, 'result': {'artifact': f'{job_id}.png', 'job_echo': job_id}}
                        (spool / f'{job_id}.response.json').write_text(json.dumps(resp), encoding='utf-8')
                    time.sleep(0.02)

            def poll(self):
                return None if self.alive else 0

            def stop(self):
                self.alive = False
                self.stop_event.set()

            def close(self):
                self.stop()

        eng = BlenderEngine(self.store, self.ws, self.jobs, self.arts, self.sched, _NoopGuard(), process_factory=FakeBlenderDaemon)
        try:
            j1 = eng.queue_operation('ws1', 'render', {'samples': 4}, peer=self.peer_a)
            w1 = self.jobs.wait(j1['id'], max_wait_seconds=10, peer_id='peer-a')
            self.assertEqual(w1['job']['status'], 'succeeded')
            self.assertEqual(len(w1['job']['artifacts']), 1)

            # Second job reuses the SAME persistent daemon and MUST still collect its artifact!
            j2 = eng.queue_operation('ws1', 'render', {'samples': 8}, peer=self.peer_a)
            w2 = self.jobs.wait(j2['id'], max_wait_seconds=10, peer_id='peer-a')
            self.assertEqual(w2['job']['status'], 'succeeded')
            self.assertEqual(len(w2['job']['artifacts']), 1)
            self.assertNotEqual(w1['job']['artifacts'][0]['artifact_id'], w2['job']['artifacts'][0]['artifact_id'])
            # Daemon was spawned only ONCE!
            self.assertEqual(len(spawned), 1)
            # Ephemeral blender-out directories were cleaned up
            self.assertFalse((self.store.data_dir / 'blender-out' / j1['id']).exists())
            self.assertFalse((self.store.data_dir / 'blender-out' / j2['id']).exists())
        finally:
            eng.stop_all()

    # --- P0-2: Cross-peer job, artifact, request_id, and Blender stop isolation ---
    def test_p0_2_cross_peer_isolation(self):
        job_a, created_a = self.jobs.create(
            engine='godot', operation='capture', project_id='shared',
            peer_id='peer-a', arguments={'scene': 'a.tscn'}, request_id='1' * 32,
        )
        self.assertTrue(created_a)
        # Same request_id from peer-b is completely independent (no conflict, no leakage!)
        job_b, created_b = self.jobs.create(
            engine='godot', operation='capture', project_id='shared',
            peer_id='peer-b', arguments={'scene': 'b.tscn'}, request_id='1' * 32,
        )
        self.assertTrue(created_b)
        self.assertNotEqual(job_a['id'], job_b['id'])

        # peer-b cannot read, wait, or cancel peer-a's job
        with self.assertRaises(ValueError):
            self.jobs.get(job_a['id'], peer_id='peer-b')
        with self.assertRaises(ValueError):
            self.jobs.wait(job_a['id'], max_wait_seconds=1, peer_id='peer-b')
        with self.assertRaises(ValueError):
            self.jobs.cancel(job_a['id'], peer_id='peer-b')
        # Admin CAN see & cancel both
        self.assertEqual(len(self.jobs.list_recent(admin=True)), 2)
        self.assertEqual(self.jobs.cancel(job_a['id'], admin=True)['status'], 'cancelled')

        # peer-b cannot access peer-a's artifact
        art_a = self.arts.register_bytes(b'secret', 'note.txt', peer_id='peer-a', project_id='shared')
        self.arts.get(art_a['artifact_id'], peer_id='peer-a')
        with self.assertRaises(ValueError):
            self.arts.get(art_a['artifact_id'], peer_id='peer-b')

        # Blender stop from peer-b cannot kill peer-a's running Blender process
        class DummyProc:
            def __init__(self):
                self.stopped = False
            def poll(self):
                return 0 if self.stopped else None
            def stop(self):
                self.stopped = True
            def close(self):
                pass

        bl = BlenderEngine(self.store, self.ws, self.jobs, self.arts, self.sched, _NoopGuard())
        _, root_a = self.ws.ensure('same-ws', peer=self.peer_a)
        proc_a = DummyProc()
        bl.processes[root_a] = proc_a
        bl.session_action('stop', project_id=None, peer=self.peer_b)
        self.assertFalse(proc_a.stopped)
        bl.session_action('stop', project_id='same-ws', peer=self.peer_b)
        self.assertFalse(proc_a.stopped)
        bl.session_action('stop', project_id='same-ws', peer=self.peer_a)
        self.assertTrue(proc_a.stopped)

    # --- P0-3: Unreal allow_scripts=False omits PythonScriptPlugin and blocks python/console tools ---
    def test_p0_3_unreal_allow_scripts_gating(self):
        fake_ue = self.base / 'UnrealEditor-LocalGpu.exe'
        fake_ue.write_bytes(b'MZ')
        self.store.update_engines({'unreal_executable': str(fake_ue)})

        _, root_no = self.ws.ensure('ue-no-scripts', peer=self.peer_b)
        (root_no / 'Game.uproject').write_text('{}', encoding='utf-8')
        _, root_yes = self.ws.ensure('ue-yes-scripts', peer=self.peer_a)
        (root_yes / 'Game.uproject').write_text('{}', encoding='utf-8')

        captured_cmds = []

        class FakeProc:
            def __init__(self, args, cwd, log_path, env=None, **kw):
                captured_cmds.append(list(args))
                self.alive = True
            def poll(self):
                return None if self.alive else 0
            def stop(self):
                self.alive = False
            def close(self):
                pass

        ue = UnrealEngine(self.store, self.ws, self.sched, _NoopGuard(), process_factory=FakeProc)
        try:
            ue.session_action('ue-no-scripts', 'start', peer=self.peer_b)
            cmd_no = ' '.join(captured_cmds[-1])
            self.assertIn('-EnablePlugins=ModelContextProtocol,AllToolsets', cmd_no)
            self.assertIn('-DisablePlugins=MCPClientToolset,PythonScriptPlugin', cmd_no)

            # Verify tool filtering (including camelCase names) when allow_scripts=False
            sess_no = ue._session_for(root_no)
            with mock.patch.object(sess_no, '_rpc', return_value={
                'tools': [
                    {'name': 'get_level_actors', 'description': 'List actors'},
                    {'name': 'run_python_script', 'description': 'Run python'},
                    {'name': 'executePython', 'description': 'Run camelCase python'},
                    {'name': 'consoleCommand', 'description': 'Run camelCase console'},
                    {'name': 'execute_console_command', 'description': 'Console cmd'},
                ]
            }):
                listed = ue.list_tools('ue-no-scripts', peer=self.peer_b)
                self.assertEqual(listed['tools'], ['get_level_actors'])
                for blocked in ('run_python_script', 'executePython', 'consoleCommand', 'execute_console_command'):
                    with self.assertRaises(ValueError):
                        ue.call_tool('ue-no-scripts', blocked, {}, peer=self.peer_b)

            ue.session_action('ue-yes-scripts', 'start', peer=self.peer_a)
            cmd_yes = ' '.join(captured_cmds[-1])
            self.assertIn('PythonScriptPlugin', cmd_yes)
            self.assertIn('-DisablePlugins=MCPClientToolset', cmd_yes)
            self.assertNotIn('-DisablePlugins=MCPClientToolset,PythonScriptPlugin', cmd_yes)
        finally:
            ue.stop_all()

    # --- P0-4, P1-7, P1-12: Unity CLI validation, build.run containment, no package.add, state/stop before sync ---
    def test_p0_4_p1_7_p1_12_unity_security_and_lifecycle(self):
        self.assertNotIn('package.add', QUALIFIED_BY_NAME)
        _, root = self.ws.ensure('unity-sec', peer=self.peer_a)

        # Flag injection via unknown keys rejected
        with self.assertRaises(ValueError):
            _validate_qualified_args('console.get', {'project-path': 'C:/evil'}, root)
        with self.assertRaises(ValueError):
            _validate_qualified_args('console.get', {'tail': 9999}, root)

        # package.search forces offline=True
        ps = _validate_qualified_args('package.search', {'query': 'urp', 'offline': False}, root)
        self.assertTrue(ps['offline'])

        # build.run outputPath containment
        for bad in ('../escape.exe', 'Builds/../../escape.exe', r'C:\Windows\evil.exe', '/tmp/evil'):
            with self.assertRaises(ValueError):
                _validate_qualified_args('build.run', {'outputPath': bad}, root)
        ok_build = _validate_qualified_args('build.run', {'outputPath': 'Win64/Game.exe'}, root)
        self.assertEqual(ok_build['outputPath'], 'Builds/Win64/Game.exe')

        # state/stop before any project sync should NOT raise
        unity = UnityEngine(self.store, self.ws, self.arts, self.sched, _NoopGuard())
        st = unity.session_action('empty-ws', 'state', peer=self.peer_a)
        self.assertEqual(st, {'running': False, 'ready': False, 'state': 'not_running'})
        self.assertEqual(unity.session_action('empty-ws', 'stop', peer=self.peer_a), {'stopped': True})

    # --- P0-5: Linux unprivileged tailscale0 SIOCGIFADDR fallback ---
    def test_p0_5_linux_unprivileged_tailscale_bind_fallback(self):
        bound_addrs = []
        connected = []

        class FakeSocket:
            def settimeout(self, t):
                pass
            def fileno(self):
                return 42
            def setsockopt(self, lvl, opt, val):
                raise PermissionError('CAP_NET_RAW required')
            def bind(self, addr):
                bound_addrs.append(addr)
            def connect(self, addr):
                connected.append(addr)
            def close(self):
                pass

        fake_fcntl = types.SimpleNamespace(
            ioctl=lambda fd, req, buf: b'\x00' * 20 + socket.inet_aton('100.64.10.2') + b'\x00' * 232
        )
        with mock.patch.object(sys, 'platform', 'linux'), \
             mock.patch.dict(sys.modules, {'fcntl': fake_fcntl}), \
             mock.patch('socket.socket', return_value=FakeSocket()):
            conn = client_mod._PinnedHTTPConnection('100.64.10.1', 18780, bind_tailscale=True)
            conn.connect()
        self.assertEqual(bound_addrs, [('100.64.10.2', 0)])
        self.assertEqual(connected, [('100.64.10.1', 18780)])

        # Fail closed when tailscale0 returns non-Tailscale IP
        bad_fcntl = types.SimpleNamespace(
            ioctl=lambda fd, req, buf: b'\x00' * 20 + socket.inet_aton('192.168.1.99') + b'\x00' * 232
        )
        with mock.patch.object(sys, 'platform', 'linux'), \
             mock.patch.dict(sys.modules, {'fcntl': bad_fcntl}), \
             mock.patch('socket.socket', return_value=FakeSocket()):
            conn = client_mod._PinnedHTTPConnection('100.64.10.1', 18780, bind_tailscale=True)
            with self.assertRaises(PermissionError):
                conn.connect()

    # --- P0-6 & P1-13: JobStore unknown terminal + ComfyUI unknown/error convergence + scheduler lease ---
    def test_p0_6_p1_13_job_unknown_and_comfy_convergence(self):
        # Simulate restart leaving an in-flight job -> becomes terminal 'unknown' and retryable
        j, _ = self.jobs.create(engine='godot', operation='capture', project_id='p', peer_id='peer-a', arguments={'x': 1}, request_id='b' * 32)
        self.jobs.update(j['id'], status='running')
        reloaded = JobStore(self.store.data_dir)
        w = reloaded.wait(j['id'], max_wait_seconds=5, peer_id='peer-a')
        self.assertFalse(w['waiting'])
        self.assertEqual(w['job']['status'], 'unknown')
        j_retry, created = reloaded.create(engine='godot', operation='capture', project_id='p', peer_id='peer-a', arguments={'x': 1}, request_id='b' * 32)
        self.assertTrue(created)
        self.assertEqual(j_retry['attempt'], 2)

        # ComfyUI unknown status & artifact download failure converge cleanly to failed + release lease
        comfy = ComfyEngine(self.store, self.jobs, self.arts, self.sched)
        comfy.import_workflow({
            'id': 'wf-test',
            'name': 'Test',
            'prompt': {'1': {'class_type': 'SaveImage', 'inputs': {'filename_prefix': 'x'}}},
            'parameters': {},
        })

        fake_adapter = mock.MagicMock()
        fake_adapter.submit.return_value = 'pid-1'
        fake_adapter.inspect.return_value = {'status': 'unknown'}
        with mock.patch.object(comfy, '_adapter', return_value=fake_adapter):
            cj = comfy.submit_workflow('wf-test', peer_id='peer-a')
            self.assertGreaterEqual(self.sched.remote_status()['in_use'], 1)
            cw = self.jobs.wait(cj['id'], max_wait_seconds=5, peer_id='peer-a')
            self.assertFalse(cw['waiting'])
            self.assertEqual(cw['job']['status'], 'failed')
            self.assertEqual(self.sched.remote_status()['in_use'], 0)

        fake_adapter2 = mock.MagicMock()
        fake_adapter2.submit.return_value = 'pid-2'
        fake_adapter2.inspect.return_value = {'status': 'succeeded', 'outputs': [{'filename': 'bad.png', 'subfolder': '', 'type': 'output'}]}
        fake_adapter2.download_output_bytes.side_effect = ValueError('Output corrupt')
        with mock.patch.object(comfy, '_adapter', return_value=fake_adapter2):
            cj2 = comfy.submit_workflow('wf-test', peer_id='peer-a')
            cw2 = self.jobs.wait(cj2['id'], max_wait_seconds=5, peer_id='peer-a')
            self.assertEqual(cw2['job']['status'], 'failed')
            self.assertIn('Output corrupt', cw2['job']['error'])

        # Cancelling a ComfyUI job while ComfyUI is offline clears the job & scheduler lease cleanly
        fake_adapter3 = mock.MagicMock()
        fake_adapter3.submit.return_value = 'pid-3'
        fake_adapter3.cancel_pending.side_effect = ValueError('ComfyUI is offline on this host.')
        with mock.patch.object(comfy, '_adapter', return_value=fake_adapter3):
            cj3 = comfy.submit_workflow('wf-test', peer_id='peer-a')
            self.assertGreaterEqual(self.sched.remote_status()['in_use'], 1)
            cancelled = self.jobs.cancel(cj3['id'], peer_id='peer-a')
            self.assertEqual(cancelled['status'], 'cancelled')
            self.assertEqual(self.sched.remote_status()['in_use'], 0)

    # --- P0-7: ZIP bomb (spoofed header, oversized entry, and oversized multi-entry tar.gz) blocked ---
    def test_p0_7_zip_bomb_spoofed_header_blocked(self):
        import tarfile
        _, root = self.ws.ensure('zip-bomb', peer=self.peer_a)
        payload = b''.join(hashlib.sha256(f'blk-{i}'.encode()).digest() for i in range(4096))  # 128 KiB

        # 1) Spoofed ZIP header (file_size lied as 10 bytes) -> rejected cleanly as ValueError, no extraction
        zpath = root / 'bomb.zip'
        with zipfile.ZipFile(zpath, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('big.bin', payload)
        raw = bytearray(zpath.read_bytes())
        orig_sz = struct.pack('<I', len(payload))
        spoof_sz = struct.pack('<I', 10)
        cd = raw.rindex(b'PK\x01\x02')
        self.assertEqual(bytes(raw[22:26]), orig_sz)
        self.assertEqual(bytes(raw[cd + 24:cd + 28]), orig_sz)
        raw[22:26] = spoof_sz
        raw[cd + 24:cd + 28] = spoof_sz
        zpath.write_bytes(bytes(raw))
        with self.assertRaises(ValueError):
            self.ws.extract_archive('zip-bomb', 'bomb.zip', 'out-spoof', peer=self.peer_a)
        self.assertFalse((root / 'out-spoof').exists())

        # 2) Valid compressed ZIP exceeding MAX_ARCHIVE_ENTRY_BYTES -> blocked with size limit error
        zpath2 = root / 'big.zip'
        with zipfile.ZipFile(zpath2, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr('big.bin', b'A' * (64 * 1024))
        with mock.patch.object(ws_mod, 'MAX_ARCHIVE_ENTRY_BYTES', 32 * 1024):
            with self.assertRaises(ValueError) as ctx:
                self.ws.extract_archive('zip-bomb', 'big.zip', 'out-big', peer=self.peer_a)
            self.assertIn('size limit', str(ctx.exception))
        self.assertFalse((root / 'out-big').exists())

        # 3) Multi-file tar.gz where each entry fits entry cap, but actual streamed bytes exceed total cap
        tpath = root / 'multi.tar.gz'
        with tarfile.open(tpath, 'w:gz') as tf:
            for name in ('a.bin', 'b.bin'):
                data = b'Z' * (24 * 1024)
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
        with mock.patch.object(ws_mod, 'MAX_ARCHIVE_TOTAL_BYTES', 32 * 1024):
            with self.assertRaises(ValueError) as ctx2:
                self.ws.extract_archive('zip-bomb', 'multi.tar.gz', 'out-tar', peer=self.peer_a)
            self.assertIn('size limit', str(ctx2.exception))
        self.assertFalse((root / 'out-tar').exists())

    # --- P1-1 / P1-2 / P1-4: Privacy redaction, data URI, JPEG/WebP/PNG sRGB stripping ---
    def test_p1_privacy_hardening(self):
        txt = 'See file:///C:/Work/demo-app/app.py:42 on Intel(R) Core(TM) i9-14900K + NVIDIA L40S at 2026-12-25 13:30:00+08:00 (UTC+8)'
        red = redact_text(txt)
        self.assertIn('[local-path]:42', red)
        self.assertNotIn('i9-14900K', red)
        self.assertNotIn('L40S', red)
        self.assertIn('2026-12-25T05:30:00Z', red)
        self.assertNotIn('UTC+8', red)

        # Inline data:image/png;base64, URI gets metadata stripped without swallowing trailing text
        dirty_b64 = base64.b64encode(_sample_png_with_srgb()).decode('ascii')
        out_uri = redact_text('img=data:image/png;base64,' + dirty_b64 + ' trailing=ok')
        self.assertTrue(out_uri.endswith(' trailing=ok'))
        clean_b64 = out_uri.split('base64,', 1)[1].split(' ', 1)[0]
        clean_png = base64.b64decode(clean_b64)
        self.assertNotIn(b'SECRET-RTX-5090', clean_png)
        self.assertIn(b'sRGB', clean_png)
        self.assertIn(b'gAMA', clean_png)

        # JPEG & WebP metadata stripping
        clean_jpg = strip_jpeg_metadata(_sample_jpeg_with_exif())
        self.assertTrue(clean_jpg.startswith(b'\xff\xd8'))
        self.assertTrue(clean_jpg.endswith(b'\xff\xd9'))
        self.assertNotIn(b'DESKTOP-SECRET', clean_jpg)
        self.assertNotIn(b'RTX 5090', clean_jpg)

        clean_webp = strip_webp_metadata(_sample_webp_with_exif())
        self.assertTrue(clean_webp.startswith(b'RIFF'))
        self.assertNotIn(b'RTX5090SECRET', clean_webp)
        self.assertEqual(struct.unpack('<I', clean_webp[4:8])[0], len(clean_webp) - 8)

        # ArtifactStore automatically strips JPEG/WebP and redacts .shader/.json
        jpg_art = self.arts.register_bytes(_sample_jpeg_with_exif(), 'shot.jpg', peer_id='peer-a')
        _, jpg_path = self.arts.get(jpg_art['artifact_id'], peer_id='peer-a')
        self.assertNotIn(b'DESKTOP-SECRET', jpg_path.read_bytes())

    # --- P1-5: Godot capture blocks GDScript when allow_scripts=False ---
    def test_p1_5_godot_capture_blocks_gdscript_when_disallowed(self):
        fake_godot = self.base / 'Godot-LocalGpu.exe'
        fake_godot.write_bytes(b'MZ')
        self.store.update_engines({'godot_executable': str(fake_godot)})
        _, root = self.ws.ensure('gd-test', peer=self.peer_b)
        (root / 'project.godot').write_text('[application]\nconfig/name="Demo"\n', encoding='utf-8')
        (root / 'scenes').mkdir()
        (root / 'scenes/main.tscn').write_text('[gd_scene format=3]\n[node name="Root" type="Node3D"]\n', encoding='utf-8')
        (root / 'evil.gd').write_text('extends Node\n', encoding='utf-8')

        gd = GodotEngine(self.store, self.ws, self.jobs, self.arts, self.sched, _NoopGuard())
        with self.assertRaises(ValueError) as ctx:
            gd.queue_capture('gd-test', peer=self.peer_b)
        self.assertIn('allow_scripts', str(ctx.exception))

        (root / 'evil.gd').unlink()
        (root / 'scenes/main.tscn').write_text('[gd_scene format=3]\n[sub_resource type="GDScript" id="1"]\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            gd.queue_capture('gd-test', peer=self.peer_b)

        # Fail closed on binary .scn and >4 MiB .tscn when allow_scripts=False
        (root / 'scenes/main.tscn').write_text('[gd_scene format=3]\n[node name="Root" type="Node3D"]\n', encoding='utf-8')
        (root / 'scenes/hidden.scn').write_bytes(b'RSRC')
        with self.assertRaises(ValueError):
            gd.queue_capture('gd-test', peer=self.peer_b)
        (root / 'scenes/hidden.scn').unlink()
        (root / 'scenes/main.tscn').write_bytes(b'[gd_scene format=3]\n' + b';' * (4 * 1024 * 1024 + 64))
        with self.assertRaises(ValueError):
            gd.queue_capture('gd-test', peer=self.peer_b)

    # --- P1-6: Blender worker AST guard + read/write filesystem guard ---
    def test_p1_6_blender_worker_sandbox_guard(self):
        import importlib.util
        spool = self.base / 'bw-spool'
        out = self.base / 'bw-out'
        proj = self.base / 'bw-proj'
        outside = self.base / 'bw-outside'
        for d in (spool, out, proj, outside):
            d.mkdir()
        (outside / 'host_secret.txt').write_text('top-secret', encoding='utf-8')
        (proj / 'ok.txt').write_text('allowed', encoding='utf-8')
        settings_file = spool / 'settings.json'
        settings_file.write_text(json.dumps({'project': str(proj), 'spool': str(spool), 'outputs': str(out)}), encoding='utf-8')

        fake_bpy = types.SimpleNamespace(
            context=types.SimpleNamespace(preferences=types.SimpleNamespace(use_preferences_save=True)),
            app=types.SimpleNamespace(timers=types.SimpleNamespace(register=lambda *a, **kw: None)),
            utils=types.SimpleNamespace(resource_path=lambda kind: ''),
        )
        fake_mathutils = types.SimpleNamespace(Vector=lambda v: v)
        worker_path = pathlib.Path(__file__).resolve().parent.parent / 'gpu_mcp' / 'engines' / 'blender_worker.py'
        spec = importlib.util.spec_from_file_location('test_blender_worker_mod', worker_path)
        mod = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {'bpy': fake_bpy, 'mathutils': fake_mathutils}), \
             mock.patch.object(sys, 'argv', ['blender', '--', str(settings_file)]):
            spec.loader.exec_module(mod)

        # run_script is now subject to _check_inline_code (blocks subprocess/ctypes/etc.)
        (proj / 'bad.py').write_text('import subprocess\nresult = 1\n', encoding='utf-8')
        res = mod._execute('run_script', {'path': 'bad.py'}, 'j1', out_dir=out)
        self.assertFalse(res['executed'])
        self.assertIn('Module blocked', res['diagnostic']['message'])

        # Reading host files outside workspace is blocked inside _project_write_guard
        (proj / 'read_out.py').write_text(f'open({str(outside / "host_secret.txt")!r}, "r").read()\n', encoding='utf-8')
        res2 = mod._execute('run_script', {'path': 'read_out.py'}, 'j2', out_dir=out)
        self.assertFalse(res2['executed'])
        self.assertIn('Reading outside', res2['diagnostic']['message'])

        # Reading & writing inside workspace works normally
        (proj / 'good.py').write_text('data = open("ok.txt").read()\nopen("out.txt", "w").write(data + "!")\nresult = data\n', encoding='utf-8')
        res3 = mod._execute('run_script', {'path': 'good.py'}, 'j3', out_dir=out)
        self.assertTrue(res3['executed'])
        self.assertEqual(res3['result'], 'allowed')
        self.assertEqual((proj / 'out.txt').read_text(encoding='utf-8'), 'allowed!')

    # --- P1-8 / P1-9 / P1-10 / P1-11 / P1-14 / P1-18 / P1-19 / P1-20 / P2-3 ---
    def test_config_network_sync_vroid_and_http_regressions(self):
        # P1-8: private_wg rejects Tailscale 100.64/10, and deleting peer unbinds listener
        with self.assertRaises(ValueError):
            self.store.upsert_peer({
                'id': 'bad-wg', 'name': 'Bad', 'peer_ip': '100.64.10.2',
                'listen_ip': '10.0.0.1', 'network_type': 'private_wg',
            })
        p = self.store.upsert_peer({
            'id': 'wg1', 'name': 'WG1', 'peer_ip': '10.0.0.2',
            'listen_ip': '10.0.0.1', 'network_type': 'private_wg',
        })
        self.assertEqual(self.store.active_listen_ips(), ['10.0.0.1'])
        self.store.delete_peer(p['id'])
        self.assertEqual(self.store.active_listen_ips(), [])

        # P1-9 & P1-10: cross-peer put_blob rejected; file->dir & dir->file replacement; config.json & obj/ allowed
        data1 = b'{"ok":true}'
        h1 = hashlib.sha256(data1).hexdigest()
        plan = self.sync.create_plan('sw', [
            {'path': 'config.json', 'sha256': h1, 'bytes': len(data1)},
            {'path': 'obj/cube.obj', 'sha256': h1, 'bytes': len(data1)},
            {'path': 'morph', 'sha256': h1, 'bytes': len(data1)},
        ], peer=self.peer_a)
        with self.assertRaises(ValueError):
            self.sync.put_blob(h1, io.BytesIO(data1), len(data1), peer=self.peer_b, plan_id=plan['plan_id'])
        self.assertTrue(self.sync.put_blob(h1, io.BytesIO(data1), len(data1), peer=self.peer_a, plan_id=plan['plan_id'])['complete'])
        self.sync.commit_plan(plan['plan_id'], peer=self.peer_a)

        # Replace file 'morph' with directory 'morph/child.txt' using delete_missing=True
        plan2 = self.sync.create_plan('sw', [
            {'path': 'morph/child.txt', 'sha256': h1, 'bytes': len(data1)},
        ], delete_missing=True, peer=self.peer_a)
        self.sync.commit_plan(plan2['plan_id'], peer=self.peer_a)
        _, ws_root = self.ws.ensure('sw', peer=self.peer_a)
        self.assertTrue((ws_root / 'morph/child.txt').is_file())

        # Replace directory 'morph/child.txt' back with file 'morph'
        plan3 = self.sync.create_plan('sw', [
            {'path': 'morph', 'sha256': h1, 'bytes': len(data1)},
        ], delete_missing=True, peer=self.peer_a)
        self.sync.commit_plan(plan3['plan_id'], peer=self.peer_a)
        self.assertTrue((ws_root / 'morph').is_file())

        # P1-11: VRoid set_vrm_license succeeds on existing .vrm without replace=True
        vroid = VroidEngine(self.store, self.ws, self.arts, self.sched, _NoopGuard())
        _, vroot = self.ws.ensure('vroid-ws', peer=self.peer_a)
        (vroot / 'char.vrm').write_bytes(_minimal_vrm_bytes())
        vres = vroid.call('vroid-ws', 'set_vrm_license', {'path': 'char.vrm', 'license_preset': 'commercial_modifiable'}, peer=self.peer_a)
        self.assertTrue(vres['saved'])

    def test_p1_14_p1_18_p1_19_p2_3_http_unicode_and_client_proxy(self):
        rt = GpuMcpRuntime(self.cfg_path)
        tok = 'c' * 64
        rt.config_store.data['peers'].append({
            'id': 'p-http', 'name': 'HTTP Test', 'peer_ip': '127.0.0.1', 'listen_ip': '127.0.0.1',
            'network_type': 'private_wg', 'token': tok,
            'allowed_modules': ['godot', 'blender'],  # comfyui intentionally omitted
            'allow_scripts': True, 'enabled': True,
        })
        srv = GpuMcpServer(rt)
        httpd = _ThreadingServer(('127.0.0.1', 0), make_remote_handler(rt, srv.mcp_handler))
        port = httpd.server_port
        srv.remote_servers['127.0.0.1'] = httpd
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            # P2-3: HTTP 405 on GET /mcp includes Allow: POST, DELETE
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
            conn.request('GET', '/mcp', headers={'Authorization': 'Bearer ' + tok})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 405)
            self.assertEqual(resp.getheader('Allow'), 'POST, DELETE')
            resp.read()
            conn.close()

            # P1-14: Unicode/CJK filename download works cleanly over HTTP and preserves filename
            cli = client_mod.GpuMcpClient(f'http://127.0.0.1:{port}', tok, workspace='uni', enforce_linux_tailnet=False)
            _, wroot = rt.workspaces.ensure('uni', peer={'id': 'p-http'})
            (wroot / '角色.vrm').write_bytes(b'VRM-DATA')
            dl_dir = self.base / 'dl-uni'
            rec = cli.pull_workspace_file('角色.vrm', str(dl_dir))
            self.assertEqual(pathlib.Path(rec['path']).name, '角色.vrm')
            self.assertEqual(pathlib.Path(rec['path']).read_bytes(), b'VRM-DATA')

            # P1-19: gpu_transfer omits upload_comfy when comfyui is disabled + JSON-RPC batch works
            inp = io.BytesIO((json.dumps([
                {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}},
                {'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}},
                {'jsonrpc': '2.0', 'id': 2, 'method': 'ping', 'params': {}},
            ]) + '\n').encode('utf-8'))
            out = io.BytesIO()
            client_mod.run_stdio_proxy(cli, stdin_stream=inp, stdout_stream=out)
            batch_reply = json.loads(out.getvalue().decode('utf-8').strip())
            self.assertIsInstance(batch_reply, list)
            self.assertEqual(len(batch_reply), 2)
            tools = batch_reply[0]['result']['tools']
            gt = next(t for t in tools if t['name'] == 'gpu_transfer')
            self.assertNotIn('upload_comfy', gt['inputSchema']['properties']['action']['enum'])

            # P1-18: flat mode exposes optional workspace_id on workspace_push/pull_file
            flat_cli = client_mod.GpuMcpClient(f'http://127.0.0.1:{port}', tok, workspace='uni', mode='flat', enforce_linux_tailnet=False)
            local_flat = client_mod._local_tools(flat_cli, [{'name': 'workspace_files'}, {'name': 'artifact_info'}])
            wp = next(t for t in local_flat if t['name'] == 'workspace_push')
            self.assertIn('workspace_id', wp['inputSchema']['properties'])

            # P1-20: Missing required parameter returns crisp message instead of raw KeyError
            bad_call = cli.mcp_rpc({
                'jsonrpc': '2.0', 'id': 9, 'method': 'tools/call',
                'params': {'name': 'gpu_job', 'arguments': {'action': 'status'}},
            })
            self.assertTrue(bad_call['result']['isError'])
            self.assertIn('Missing required parameter', bad_call['result']['content'][0]['text'])
        finally:
            srv.stop()
            rt.shutdown()

    def test_high_load_resilience_egress_guard_tailscale_and_sddl_acl_fastpath(self):
        import os
        from gpu_mcp.process import EgressGuard, STRICT_BLOCKED_CIDRS, _FW_TIMEOUT
        from gpu_mcp.network import _PROBE_TIMEOUT
        from gpu_mcp.sandbox import _windows_has_exact_sid_ace

        # 1) EgressGuard: single batched query covers multiple engines, tolerates TimeoutExpired within grace,
        #    and strictly fails closed when firewall profile is disabled, rule is missing, grace expires, or invalidated!
        fake_blender = self.base / 'blender-local-gpu.exe'
        fake_godot = self.base / 'godot-local-gpu.exe'
        fake_blender.write_bytes(b'MZ')
        fake_godot.write_bytes(b'MZ')
        self.store.update_engines({
            'blender_executable': str(fake_blender),
            'godot_executable': str(fake_godot),
            'require_firewall': True,
        })
        guard = EgressGuard(self.store, ttl_seconds=180.0, stale_grace_seconds=300.0)
        snap_ok = {
            'profiles_ok': True,
            'rules': {
                'gpu mcp - blender - block external network': [(os.path.normcase(str(fake_blender.resolve())), STRICT_BLOCKED_CIDRS)],
                'gpu mcp - godot - block external network': [(os.path.normcase(str(fake_godot.resolve())), STRICT_BLOCKED_CIDRS)],
            },
        }
        calls = []
        with mock.patch('gpu_mcp.process.os.name', 'nt'), \
                mock.patch.object(guard, '_query_all_rules', side_effect=lambda: (calls.append(1), snap_ok)[1]):
            self.assertTrue(guard.ready('blender'))
            self.assertTrue(guard.ready('godot'))
            self.assertEqual(len(calls), 1, 'Batched snapshot should serve both engines in 1 query')

        # Transient TimeoutExpired within grace preserves verified snapshot instead of false failure
        with mock.patch('gpu_mcp.process.os.name', 'nt'), \
                mock.patch.object(guard, '_query_all_rules', return_value=_FW_TIMEOUT):
            self.assertTrue(guard.ready('blender', force=True))
            # Once grace expires -> strictly fails closed!
            guard._verified_at -= 600.0
            self.assertFalse(guard.ready('blender', force=True))

        # Disabled firewall profile ALWAYS fails closed immediately (never reuses stale cache)
        with mock.patch('gpu_mcp.process.os.name', 'nt'), \
                mock.patch.object(guard, '_query_all_rules', return_value=snap_ok):
            self.assertTrue(guard.ready('blender', force=True))
        with mock.patch('gpu_mcp.process.os.name', 'nt'), \
                mock.patch.object(guard, '_query_all_rules', return_value={'profiles_ok': False, 'rules': {}}):
            self.assertFalse(guard.ready('blender', force=True))
        # invalidate() wipes grace so immediate timeout fails closed
        with mock.patch('gpu_mcp.process.os.name', 'nt'), \
                mock.patch.object(guard, '_query_all_rules', return_value=snap_ok):
            self.assertTrue(guard.ready('blender', force=True))
        guard.invalidate()
        neg_calls = []
        with mock.patch('gpu_mcp.process.os.name', 'nt'), \
                mock.patch.object(guard, '_query_all_rules', side_effect=lambda: (neg_calls.append(1), _FW_TIMEOUT)[1]):
            self.assertFalse(guard.ready('blender'))
            self.assertFalse(guard.ready('godot'))
            self.assertEqual(len(neg_calls), 1, 'Ungraced timeout must negative-cache across engines instead of 5x30s')

        # GpuMcpRuntime uses widened production defaults (60s Tailscale, 180s EgressGuard)
        rt_defaults = GpuMcpRuntime(self.cfg_path)
        try:
            self.assertEqual(rt_defaults.ts_cache.ttl, 60.0)
            self.assertEqual(rt_defaults.guard.ttl, 180.0)
        finally:
            rt_defaults.shutdown()

        # 2) TailscaleCache: tolerates TimeoutExpired within grace, fails closed on real stopped backend or expired grace
        ts = TailscaleCache(ttl_seconds=60.0, stale_grace_seconds=180.0)
        with mock.patch.object(ts, '_probe', return_value=('100.64.10.1', frozenset({'100.64.10.2'}))):
            self.assertTrue(ts.accepts('100.64.10.1', '100.64.10.2'))
        with mock.patch.object(ts, '_probe', return_value=(_PROBE_TIMEOUT, frozenset())):
            ts._expires_at = 0.0
            self.assertTrue(ts.accepts('100.64.10.1', '100.64.10.2'))
            # After grace expires -> strictly fails closed
            ts._verified_at -= 300.0
            ts._expires_at = 0.0
            ts._last_probe_at = 0.0
            self.assertFalse(ts.accepts('100.64.10.1', '100.64.10.2'))
        # Real BackendState != Running (returns None, not _PROBE_TIMEOUT) -> immediate fail-closed!
        # First verify 3s miss-reprobe debounce blocks immediate reprobe storms
        debounce_calls = []
        with mock.patch.object(ts, '_probe', side_effect=lambda: (debounce_calls.append(1), ('100.64.10.1', frozenset({'100.64.10.2'})))[1]):
            self.assertFalse(ts.accepts('100.64.10.1', '100.64.10.2'))
            self.assertEqual(len(debounce_calls), 0, '3s miss debounce must block immediate re-probe storm')
        ts._expires_at = 0.0
        ts._last_probe_at = 0.0
        with mock.patch.object(ts, '_probe', return_value=('100.64.10.1', frozenset({'100.64.10.2'}))):
            self.assertTrue(ts.accepts('100.64.10.1', '100.64.10.2'))
        with mock.patch.object(ts, '_probe', return_value=(None, frozenset())):
            ts._expires_at = 0.0
            ts._last_probe_at = 0.0
            self.assertFalse(ts.accepts('100.64.10.1', '100.64.10.2'))

        # 3) _windows_has_exact_sid_ace: SDDL fast-path validates exact masks & protected DACL
        sid = 'S-1-15-2-111-222'
        d = self.base / 'sddl_dir'
        d.mkdir()
        with mock.patch('gpu_mcp.sandbox.os.name', 'nt'):
            # Unprotected D:AI + exact Modify mask passes M, fails require_protected=True
            with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value=f'D:AI(A;OICI;0x1301bf;;;{sid})(A;OICIID;FA;;;SY)'):
                self.assertTrue(_windows_has_exact_sid_ace(d, sid, 'M'))
                self.assertFalse(_windows_has_exact_sid_ace(d, sid, 'RX', require_protected=True))
            # Protected D:PAI + exact RX mask passes RX + require_protected=True
            with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value=f'D:PAI(A;OICI;0x1200a9;;;{sid})(A;OICI;FA;;;SY)'):
                self.assertTrue(_windows_has_exact_sid_ace(d, sid, 'RX', require_protected=True))
                self.assertFalse(_windows_has_exact_sid_ace(d, sid, 'M'))
            # Protected D:PAI with extra write ACE for AC or WD (Everyone) fails closed!
            with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value=f'D:PAI(A;OICI;0x1200a9;;;{sid})(A;OICI;0x1301bf;;;AC)'):
                self.assertFalse(_windows_has_exact_sid_ace(d, sid, 'RX', require_protected=True))
            with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value=f'D:PAI(A;OICI;0x1200a9;;;{sid})(A;OICI;GW;;;WD)'):
                self.assertFalse(_windows_has_exact_sid_ace(d, sid, 'RX', require_protected=True))
            # Inherited (ID) or No-Propagate (NP) ACE fails closed
            with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value=f'D:PAI(A;OICIID;0x1200a9;;;{sid})'):
                self.assertFalse(_windows_has_exact_sid_ace(d, sid, 'RX', require_protected=True))
            with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value=f'D:PAI(A;OICINP;0x1200a9;;;{sid})'):
                self.assertFalse(_windows_has_exact_sid_ace(d, sid, 'RX', require_protected=True))
            # Conditional ACE with nested parentheses (XA;...;(condition)) MUST fail closed!
            cond_sddl = f'D:PAI(A;OICI;0x1200a9;;;{sid})(XA;OICI;FA;;;AC;(Member_of {{SID(S-1-15-2-1)}}))'
            with mock.patch('gpu_mcp.sandbox._windows_dir_sddl', return_value=cond_sddl):
                self.assertFalse(_windows_has_exact_sid_ace(d, sid, 'RX', require_protected=True))

        # Regular file target (e.g. git worktree .git file) omits (OI)(CI) in _icacls_grant
        from gpu_mcp.sandbox import _icacls_grant
        f_git = self.base / 'dot_git_file'
        f_git.write_text('gitdir: ../real/.git', encoding='utf-8')
        seen_cmds = []
        with mock.patch('gpu_mcp.sandbox.subprocess.run', side_effect=lambda cmd, **kw: (seen_cmds.append(cmd), mock.Mock(returncode=0))[1]):
            self.assertTrue(_icacls_grant(f_git, sid, 'RX'))
            self.assertTrue(_icacls_grant(d, sid, 'RX'))
        self.assertIn(f'*{sid}:RX', seen_cmds[0])
        self.assertIn(f'*{sid}:(OI)(CI)RX', seen_cmds[1])


if __name__ == '__main__':
    unittest.main()
