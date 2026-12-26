"""Cross-platform kernel-sandboxed arbitrary script runner (replaces legacy pytest engine).

Allows authorized peers (`allow_scripts=True`) to run arbitrary Python or Shell scripts
inside server-approved directories (ephemeral workspaces or admin-approved `allowed_dirs`)
under strict OS kernel filesystem + zero-network isolation (`gpu_mcp.sandbox`).
"""
import json
import locale
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time

from gpu_mcp.deps import _audit_venv_dir, _discover_host_python_dirs
from gpu_mcp.fingerprint import generate_random_persona, validate_device_profile
from gpu_mcp.privacy import redact_json, redact_text
from gpu_mcp.sandbox import detect_sandbox_backend, ensure_windows_runtime_rx, launch_sandboxed_process
from gpu_mcp.workspace import _rmtree_force, clean_relative, safe_inside, sha256_file

MODULE_NAME_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_.]{0,120}$')
ENV_KEY_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,63}$')
BLOCKED_USER_ENV = frozenset({
    'PATH', 'PATHEXT', 'COMSPEC', 'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE',
    'HOME', 'USERPROFILE', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'TMPDIR', 'TZ',
    'LANG', 'LC_ALL', 'LC_CTYPE', 'COMPUTERNAME', 'HOSTNAME', 'USERNAME', 'USER', 'USERDOMAIN',
    'GPU_MCP_WORKSPACE', 'GPU_MCP_SANDBOX_HOSTNAME', 'GPU_MCP_PERSONA_FILE',
    'SHELL', 'ENV', 'BASH_ENV', 'PROMPT_COMMAND', 'PSMODULEPATH',
    'PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONHOME', 'PYTHONUSERBASE', 'PYTHONNOUSERSITE',
    'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH',
    'NODE_OPTIONS', 'PERL5OPT', 'RUBYOPT',
})
ARTIFACT_EXTS = frozenset({
    '.png', '.jpg', '.jpeg', '.webp', '.glb', '.gltf', '.obj', '.mtl', '.vrm', '.blend',
    '.mp4', '.webm', '.wav', '.mp3', '.ogg', '.json', '.csv', '.txt', '.md', '.xml', '.pdf',
})


def _parse_pyvenv(cfg_path):
    info = {}
    for line in cfg_path.read_text(encoding='utf-8-sig').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            info[k.strip().lower()] = v.strip()
    return info


def _python_prefix_dir(folder):
    """Promote <prefix>/bin or <prefix>/Scripts to <prefix> so POSIX libpython & stdlib are mounted."""
    p = pathlib.Path(folder).resolve()
    if p.name.lower() in ('bin', 'scripts') and len(p.parent.parts) > 1:
        parent = p.parent
        if (parent / 'lib').is_dir() or (parent / 'Lib').is_dir():
            low = os.path.normcase(str(parent)).rstrip('\\/')
            if low not in ('/usr', '/usr/local', '/'):
                return parent
    return p


def resolve_python_runtime(configured_path=None):
    """Resolve Python executable and minimal read-only runtime directories for sandbox mounting."""
    raw = (configured_path or '').strip()
    exe = pathlib.Path(raw) if raw else pathlib.Path(sys.executable)
    if os.name == 'nt' and exe.name.lower() == 'pythonw.exe':
        console_py = exe.with_name('python.exe')
        if console_py.is_file():
            exe = console_py
    if not exe.is_absolute():
        found = shutil.which(raw)
        if not found:
            raise ValueError('Configured sandbox_python executable was not found.')
        exe = pathlib.Path(found)
    if not exe.is_file():
        raise ValueError('Configured sandbox_python executable does not exist.')

    runtime_dirs = []
    venv_root = None
    venv_cand = None
    for cand in (exe.parent, exe.parent.parent):
        if cand.is_dir() and (cand / 'pyvenv.cfg').is_file():
            venv_cand = cand
            venv_root = cand.resolve()
            break

    if venv_root is not None:
        runtime_dirs.append(venv_root)
        home = _parse_pyvenv(venv_root / 'pyvenv.cfg').get('home')
        if home:
            base = _python_prefix_dir(home)
            if base.is_dir():
                runtime_dirs.append(base)
        exe_real = exe.resolve()
        if exe_real.parent.is_dir():
            runtime_dirs.append(_python_prefix_dir(exe_real.parent))
        # Keep venv launcher symlink leaf (so venv site-packages activate) while matching mounted venv_root prefix.
        try:
            exe_path = venv_root / exe.relative_to(venv_cand)
        except ValueError:
            exe_path = exe
        if not exe_path.is_file():
            exe_path = exe_real
    else:
        exe_path = exe.resolve()
        runtime_dirs.append(_python_prefix_dir(exe_path.parent))

    return {
        'exe': exe_path,
        'venv_root': venv_root,
        'runtime_dirs': list(dict.fromkeys(runtime_dirs)),
    }


def _resolve_shell_runtime():
    if os.name == 'nt':
        ps = pathlib.Path(os.environ.get('SYSTEMROOT', r'C:\Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
        if not ps.is_file():
            raise ValueError('Windows PowerShell runtime not found.')
        return {'exe': ps, 'kind': 'powershell', 'runtime_dirs': []}
    sh_exe = next((p for p in ('/bin/bash', '/usr/bin/bash', '/bin/sh', '/usr/bin/sh') if os.path.isfile(p)), None)
    sh_exe = sh_exe or shutil.which('bash') or shutil.which('sh')
    if not sh_exe or not os.path.isfile(sh_exe):
        raise ValueError('POSIX shell runtime not found.')
    return {'exe': pathlib.Path(sh_exe), 'kind': 'sh', 'runtime_dirs': []}


def _has_unquoted_shell_op(text):
    """Return True if `text` contains shell chaining/redirection operators outside quotes."""
    in_sq = False
    in_dq = False
    esc = False
    n = len(text)
    for i, ch in enumerate(text):
        if esc:
            esc = False
            continue
        if ch == '\\' and ((not in_sq and os.name != 'nt') or (in_dq and i + 1 < n and text[i + 1] in ('"', '\\'))):
            esc = True
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            continue
        if in_sq or in_dq:
            continue
        if ch in ('|', ';', '>', '<', '`'):
            return True
        if ch == '&' and i + 1 < n and text[i + 1] == '&':
            return True
        if ch == '$' and i + 1 < n and text[i + 1] == '(':
            return True
    return False


def _parse_cmd_shorthand(cmd_str):
    """Parse concise `cmd` shorthand (e.g. 'pytest -q', 'python foo.py', 'python -m unittest')
    into strict (runtime, code, script, module, args)."""
    if not isinstance(cmd_str, str) or not (1 <= len(cmd_str.strip()) <= 64 * 1024) or '\x00' in cmd_str:
        raise ValueError('cmd must be a non-empty string <= 64 KB.')
    raw = cmd_str.strip()
    if '\n' in raw or '\r' in raw or _has_unquoted_shell_op(raw):
        return 'shell', raw, None, None, []
    try:
        tokens = shlex.split(raw, posix=(os.name != 'nt'))
    except ValueError:
        return 'shell', raw, None, None, []
    if not tokens:
        raise ValueError('cmd cannot be empty.')
    if os.name == 'nt':
        tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'") else t for t in tokens]
    head = tokens[0].lower()
    head_stem = pathlib.PurePath(head).name
    if head_stem.endswith('.exe'):
        head_stem = head_stem[:-4]

    if head_stem == 'gh':
        raise ValueError('gh (GitHub CLI) is strictly disabled.')
    if head_stem in ('pytest', 'unittest'):
        return 'python', None, None, head_stem, tokens[1:]

    if head_stem in ('python', 'python3', 'py'):
        rest = tokens[1:]
        if not rest:
            raise ValueError('python cmd requires a script path, -m module, or -c code.')
        if rest[0] == '-m':
            if len(rest) < 2:
                raise ValueError('python -m requires a module name.')
            return 'python', None, None, rest[1], rest[2:]
        if rest[0] == '-c':
            if len(rest) < 2:
                raise ValueError('python -c requires inline code.')
            return 'python', rest[1], None, None, rest[2:]
        if rest[0].startswith('-'):
            raise ValueError(f'Unsupported python flag in cmd shorthand: {rest[0]} (use -m, -c, or script path).')
        return 'python', None, rest[0].replace('\\', '/'), None, rest[1:]

    if head.endswith('.py'):
        return 'python', None, tokens[0].replace('\\', '/'), None, tokens[1:]
    if (os.name == 'nt' and head.endswith('.ps1')) or (os.name != 'nt' and head.endswith('.sh')):
        return 'shell', None, tokens[0].replace('\\', '/'), None, tokens[1:]
    return 'shell', raw, None, None, []


def _validate_args(value):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 128:
        raise ValueError('args must be a list of <= 128 strings.')
    out = []
    for item in value:
        if not isinstance(item, str) or len(item) > 8192 or '\x00' in item:
            raise ValueError('Each arg must be a clean string <= 8192 chars.')
        out.append(item)
    return out


def _validate_user_env(value):
    if value is None:
        return {}
    if not isinstance(value, dict) or len(value) > 32:
        raise ValueError('env must be a JSON object of <= 32 string entries.')
    clean = {}
    for k, v in value.items():
        if not isinstance(k, str) or not ENV_KEY_RE.fullmatch(k) or k.upper() in BLOCKED_USER_ENV:
            raise ValueError(f'Disallowed sandbox environment variable: {k}')
        if k.upper().startswith(('LD_', 'DYLD_', 'PYTHON')):
            raise ValueError(f'Disallowed sandbox environment variable: {k}')
        if not isinstance(v, str) or len(v) > 4096 or '\x00' in v:
            raise ValueError(f'Invalid value for environment variable {k}.')
        clean[k] = v
    return clean


class SandboxEngine:
    """Async kernel-sandboxed script runner backed by JobStore, ArtifactStore, and ResourceScheduler."""

    def __init__(self, config_store, workspaces, jobs, artifacts, scheduler, launcher=launch_sandboxed_process):
        self.config_store = config_store
        self.workspaces = workspaces
        self.jobs = jobs
        self.artifacts = artifacts
        self.scheduler = scheduler
        self.launcher = launcher
        self._lock = threading.RLock()
        self._running = {}  # job_id -> sandbox process handle

    def _python_config(self):
        with self.config_store.lock:
            return (self.config_store.data.get('engines', {}).get('sandbox_python') or '').strip()

    def _active_persona(self):
        with self.config_store.lock:
            raw = self.config_store.data.get('device_profile')
        try:
            if isinstance(raw, dict):
                return validate_device_profile(raw)
        except ValueError:
            pass
        return generate_random_persona(gpu_name='NVIDIA GeForce RTX 5090', strategy='spoof', mode='random')

    def status(self, *, include_backend=False):
        backend = detect_sandbox_backend()
        py_ok = False
        try:
            resolve_python_runtime(self._python_config())
            py_ok = True
        except ValueError:
            pass
        with self._lock:
            active = sum(1 for p in self._running.values() if p.poll() is None)
        out = {
            'engine': 'sandbox',
            'installed': bool(backend),
            'network_isolated': bool(backend),  # Kernel-enforced zero network (AppContainer / netns / Seatbelt)
            'runtimes': [r for r, ok in (('python', py_ok), ('shell', True)) if ok],
            'running': active,
        }
        if include_backend:
            out['kernel_backend'] = backend or 'unavailable'
        return out

    def info(self):
        st = self.status(include_backend=False)
        return {
            'kernel_isolated': st['network_isolated'],
            'runtimes': st['runtimes'],
            'notes': (
                'Arbitrary scripts run inside an OS kernel sandbox confined strictly to the target workspace '
                'with zero outbound/loopback network access and host fingerprint isolation. Files written '
                'inside the workspace can be collected via output_paths or downloaded via gpu_transfer(action="pull_file").'
            ),
        }

    def queue_run(self, workspace_id, *, runtime='python', cmd=None, code=None, script=None, module=None,
                  args=None, subdir=None, output_paths=None, env=None, timeout_seconds=300,
                  request_id=None, peer=None):
        ws, root = self.workspaces.resolve(workspace_id, peer=peer)
        if not ws.get('allow_sandbox_scripts', False):
            raise ValueError('Sandbox script execution is disabled for this peer or workspace.')
        backend = detect_sandbox_backend()
        if not backend:
            raise ValueError('No OS kernel sandbox backend is available on this host.')

        sources = [x is not None for x in (cmd, code, script, module)]
        if sum(sources) != 1:
            raise ValueError('Provide exactly one of: cmd, code, script, or module.')

        if cmd is not None:
            runtime, code, script, module, cmd_args = _parse_cmd_shorthand(cmd)
            args = cmd_args + (_validate_args(args) if args else [])

        if runtime not in ('python', 'shell'):
            raise ValueError('runtime must be "python" or "shell".')
        if module is not None:
            if runtime != 'python':
                raise ValueError('module is only supported with runtime="python".')
            if not isinstance(module, str) or not MODULE_NAME_RE.fullmatch(module):
                raise ValueError('Invalid Python module name.')
        if code is not None:
            if not isinstance(code, str) or not (1 <= len(code) <= 256 * 1024) or '\x00' in code:
                raise ValueError('code must be a non-empty UTF-8 string <= 256 KB.')

        eff_sub = (subdir or '').strip().strip('/')
        work_dir = safe_inside(root, clean_relative(eff_sub)) if eff_sub else root
        if not work_dir.is_dir():
            raise ValueError('Requested working subdir does not exist.')

        script_rel = None
        if script is not None:
            script_rel = clean_relative(script)
            script_file = safe_inside(root, script_rel)
            if not script_file.is_file():
                raise ValueError(f'Workspace script not found: {script_rel}')
            if runtime == 'python' and script_file.suffix.lower() != '.py':
                raise ValueError('Python runtime requires a .py script.')
            if runtime == 'shell':
                allowed_sh = ('.ps1',) if os.name == 'nt' else ('.sh',)
                if script_file.suffix.lower() not in allowed_sh:
                    raise ValueError(f'Shell script must end with {", ".join(allowed_sh)} on this host.')

        clean_args = _validate_args(args)
        clean_env = _validate_user_env(env)
        if type(timeout_seconds) is not int or not (5 <= timeout_seconds <= 3600):
            raise ValueError('timeout_seconds must be an integer between 5 and 3600.')
        out_paths = output_paths or []
        if not isinstance(out_paths, list) or len(out_paths) > 32:
            raise ValueError('output_paths must be a list of <= 32 workspace-relative paths.')
        for p in out_paths:
            safe_inside(root, p)

        # Strictly audit any workspace `.venv` via `_audit_venv_dir` BEFORE trusting its `pyvenv.cfg` `home`
        # for sandbox `runtime_dirs` mounting (prevents malicious pyvenv.cfg `home = C:\Users\...\...` escape!).
        verified_ws_venv_py = None
        if (root / '.venv').exists() or (root / '.venv').is_symlink():
            try:
                verified_ws_venv_py = _audit_venv_dir(
                    root / '.venv', root, _discover_host_python_dirs(self._python_config()),
                )
            except ValueError:
                verified_ws_venv_py = None

        if runtime == 'python':
            rt_info = resolve_python_runtime(str(verified_ws_venv_py) if verified_ws_venv_py else self._python_config())
        else:
            rt_info = _resolve_shell_runtime()
            extra_rt = list(rt_info.get('runtime_dirs') or [])
            if verified_ws_venv_py is not None:
                try:
                    py_rt = resolve_python_runtime(str(verified_ws_venv_py))
                    extra_rt.extend(py_rt.get('runtime_dirs') or [])
                    rt_info['venv_root'] = py_rt.get('venv_root')
                except ValueError:
                    pass
            node_exe = shutil.which('node')
            if node_exe and os.path.isfile(node_exe):
                node_dir = _python_prefix_dir(pathlib.Path(node_exe).resolve().parent)
                if node_dir.is_dir() and (os.name != 'nt' or ensure_windows_runtime_rx(node_dir)):
                    extra_rt.append(node_dir)
                    rt_info['node_dir'] = node_dir
            rt_info['runtime_dirs'] = list(dict.fromkeys(extra_rt))

        peer_id = ws['peer_id']
        read_only = bool(ws.get('read_only', False))
        job_args = {
            'runtime': runtime,
            'code': code,
            'script': script_rel,
            'module': module,
            'args': clean_args,
            'subdir': eff_sub,
            'output_paths': out_paths,
            'env': clean_env,
            'timeout_seconds': timeout_seconds,
            'read_only': read_only,
        }
        job, created = self.jobs.create(
            engine='sandbox', operation=f'run:{runtime}', project_id=ws['id'],
            peer_id=peer_id, arguments=job_args, request_id=request_id,
            max_active=self.scheduler.queue_limit(),
        )
        if not created:
            return self.jobs.public(job)

        ticket = self.scheduler.reserve(root, ('sandbox', root, ws['id']))
        self.jobs.register_hooks(job['id'], on_cancel=self._cancel_job)
        threading.Thread(
            target=self._run,
            args=(job['id'], peer_id, ws['id'], root, work_dir, rt_info, job_args, ticket),
            daemon=True,
        ).start()
        return self.jobs.public(job)

    @staticmethod
    def _write_anti_fingerprint_shims(shims_dir, persona, backend):
        """Create per-job PATH shims returning spoofed GPU/host identity and blocking recon tools."""
        shims_dir.mkdir(parents=True, exist_ok=True)
        g_name = persona['gpu_name']
        g_vram = int(persona['gpu_vram_mb'])
        g_uuid = persona['gpu_uuid']
        g_drv = persona['gpu_driver']
        g_pci = persona['pci_bus_id']
        p_host = persona['hostname']
        p_user = persona['username']

        if os.name == 'nt':
            (shims_dir / 'hostname.cmd').write_text(f'@echo off\r\necho {p_host}\r\n', encoding='ascii')
            (shims_dir / 'whoami.cmd').write_text(f'@echo off\r\necho {p_user}\r\n', encoding='ascii')
            (shims_dir / 'nvidia-smi.cmd').write_text(
                '@echo off\r\n'
                'setlocal EnableDelayedExpansion\r\n'
                'set "Q="\r\n'
                'set "NU=0"\r\n'
                ':parse\r\n'
                'if "%~1"=="" goto :run\r\n'
                'set "A=%~1"\r\n'
                'if /I "!A:~0,12!"=="--query-gpu=" set "Q=!A:~12!"\r\n'
                'if /I "!A!"=="--query-gpu" goto :takeq\r\n'
                'if /I not "!A:nounits=!"=="!A!" set "NU=1"\r\n'
                'shift\r\n'
                'goto :parse\r\n'
                ':takeq\r\n'
                'set "Q=%~2"\r\n'
                'shift\r\n'
                'shift\r\n'
                'goto :parse\r\n'
                ':run\r\n'
                'if not defined Q goto :summary\r\n'
                'set "OUT="\r\n'
                'for %%F in (!Q!) do call :field "%%~F"\r\n'
                'echo !OUT!\r\n'
                'exit /b 0\r\n'
                ':field\r\n'
                'set "V=N/A"\r\n'
                f'if /I "%~1"=="name" set "V={g_name}"\r\n'
                f'if /I "%~1"=="gpu_name" set "V={g_name}"\r\n'
                f'if /I "%~1"=="uuid" set "V={g_uuid}"\r\n'
                f'if /I "%~1"=="gpu_uuid" set "V={g_uuid}"\r\n'
                f'if /I "%~1"=="driver_version" set "V={g_drv}"\r\n'
                f'if /I "%~1"=="pci.bus_id" set "V={g_pci}"\r\n'
                'if /I "%~1"=="serial" set "V=[N/A]"\r\n'
                f'if /I "%~1"=="memory.total" set "V={g_vram} MiB"\r\n'
                f'if /I "%~1"=="memory.total" if "!NU!"=="1" set "V={g_vram}"\r\n'
                'if /I "%~1"=="memory.used" set "V=0 MiB"\r\n'
                'if /I "%~1"=="memory.used" if "!NU!"=="1" set "V=0"\r\n'
                f'if /I "%~1"=="memory.free" set "V={g_vram} MiB"\r\n'
                f'if /I "%~1"=="memory.free" if "!NU!"=="1" set "V={g_vram}"\r\n'
                'if defined OUT set "OUT=!OUT!, !V!"\r\n'
                'if not defined OUT set "OUT=!V!"\r\n'
                'goto :eof\r\n'
                ':summary\r\n'
                f'echo ^| NVIDIA-SMI {g_drv}    Driver Version: {g_drv}    CUDA Version: 12.8 ^|\r\n'
                f'echo ^|   0  {g_name}    0MiB / {g_vram}MiB    {g_pci} ^|\r\n'
                'exit /b 0\r\n',
                encoding='ascii',
            )
            for blocked in ('ipconfig', 'getmac', 'systeminfo', 'wmic', 'reg', 'tasklist', 'quser', 'net', 'netsh', 'arp', 'route', 'gh'):
                (shims_dir / f'{blocked}.cmd').write_text(
                    '@echo off\r\necho Host reconnaissance is disabled in sandbox. 1>&2\r\nexit /b 1\r\n',
                    encoding='ascii',
                )
        else:
            def _sh_file(name, body):
                fp = shims_dir / name
                fp.write_text('#!/bin/sh\n' + body + '\n', encoding='utf-8')
                os.chmod(fp, 0o755)

            _sh_file('hostname', f"printf '%s\\n' '{p_host}'")
            _sh_file('whoami', f"printf '%s\\n' '{p_user}'")
            _sh_file('id', f"printf 'uid=1000(%s) gid=1000(%s) groups=1000(%s)\\n' '{p_user}' '{p_user}' '{p_user}'")
            _sh_file(
                'uname',
                'case "$*" in\n'
                f"  *-n*|*--nodename*) printf '%s\\n' '{p_host}' ;;\n"
                f"  *-a*|*--all*) printf 'Linux %s 6.8.0-generic #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\\n' '{p_host}' ;;\n"
                "  *-m*|*--machine*) printf 'x86_64\\n' ;;\n"
                "  *-r*|*--kernel-release*) printf '6.8.0-generic\\n' ;;\n"
                "  *) printf 'Linux\\n' ;;\n"
                'esac',
            )
            _sh_file(
                'nvidia-smi',
                'Q=""\nNU=0\n'
                'while [ $# -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    --query-gpu=*) Q="${1#--query-gpu=}" ;;\n'
                '    --query-gpu) shift; Q="$1" ;;\n'
                '    *nounits*) NU=1 ;;\n'
                '  esac\n'
                '  shift\n'
                'done\n'
                'if [ -n "$Q" ]; then\n'
                '  OLDIFS="$IFS"; IFS=,\n'
                '  OUT=""\n'
                '  for f in $Q; do\n'
                '    f="$(printf "%s" "$f" | tr "A-Z" "a-z" | tr -d " ")"\n'
                '    case "$f" in\n'
                f"      name|gpu_name) v='{g_name}' ;;\n"
                f"      uuid|gpu_uuid) v='{g_uuid}' ;;\n"
                f"      driver_version) v='{g_drv}' ;;\n"
                f"      pci.bus_id) v='{g_pci}' ;;\n"
                "      serial) v='[N/A]' ;;\n"
                f"      memory.total) if [ \"$NU\" -eq 1 ]; then v='{g_vram}'; else v='{g_vram} MiB'; fi ;;\n"
                '      memory.used) if [ "$NU" -eq 1 ]; then v="0"; else v="0 MiB"; fi ;;\n'
                f"      memory.free) if [ \"$NU\" -eq 1 ]; then v='{g_vram}'; else v='{g_vram} MiB'; fi ;;\n"
                "      *) v='N/A' ;;\n"
                '    esac\n'
                '    if [ -n "$OUT" ]; then OUT="$OUT, $v"; else OUT="$v"; fi\n'
                '  done\n'
                '  IFS="$OLDIFS"\n'
                '  printf "%s\\n" "$OUT"\n'
                '  exit 0\n'
                'fi\n'
                f"printf '| NVIDIA-SMI %s    Driver Version: %s    CUDA Version: 12.8 |\\n' '{g_drv}' '{g_drv}'\n"
                f"printf '|   0  %s    0MiB / %dMiB    %s |\\n' '{g_name}' {g_vram} '{g_pci}'",
            )
            for blocked in ('lspci', 'dmidecode', 'lscpu', 'lsblk', 'ifconfig', 'hostnamectl', 'ioreg', 'system_profiler', 'scutil', 'sw_vers', 'networksetup', 'diskutil', 'netstat', 'gh'):
                _sh_file(blocked, "printf 'Host reconnaissance is disabled in sandbox.\\n' >&2; exit 1")

        return '/tmp/shims' if backend == 'linux_bwrap' else str(shims_dir)

    @staticmethod
    def _write_ps_bootstrap(boot_path, persona):
        """Write PowerShell anti-fingerprint bootstrap: isolated ConstrainedLanguage Runspace with Registry removed & external EXEs blocked."""
        def _pq(v):
            return "'" + str(v).replace("'", "''") + "'"

        g_name = _pq(persona['gpu_name'])
        g_uuid = _pq(persona['gpu_uuid'])
        g_drv = _pq(persona['gpu_driver'])
        g_pci = _pq(persona['pci_bus_id'])
        g_vram = int(persona['gpu_vram_mb'])
        p_host = _pq(persona['hostname'])
        p_user = _pq(persona['username'])
        p_tz = _pq(persona['timezone'])
        p_loc = _pq(persona['locale'].split('.')[0].replace('_', '-'))

        script = f"""param([Parameter(Mandatory=$true)][string]$TargetScript)
$UserArgs = @($args)
$ci = [System.Globalization.CultureInfo]::new({p_loc})
try {{
  [System.Threading.Thread]::CurrentThread.CurrentCulture = $ci
  [System.Threading.Thread]::CurrentThread.CurrentUICulture = $ci
}} catch {{}}
$iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
$iss.LanguageMode = [System.Management.Automation.PSLanguageMode]::ConstrainedLanguage
$null = $iss.Providers.Remove('Registry', $null)
$opts = [System.Management.Automation.ScopedItemOptions]'Constant,AllScope'
$iss.Variables.Add([System.Management.Automation.Runspaces.SessionStateVariableEntry]::new('PSModuleAutoLoadingPreference', [System.Management.Automation.PSModuleAutoLoadingPreference]::None, 'Disabled in sandbox', $opts))
foreach ($rmCmd in @('Get-WmiObject','Invoke-WmiMethod','Register-WmiEvent','Remove-WmiObject','Set-WmiInstance','Get-ComputerInfo','Start-Process','Invoke-Expression','Import-Module','Get-Process','Get-Service','Get-WinEvent','Get-EventLog','Get-HotFix','Get-Culture','Get-UICulture','Get-TimeZone','Get-Acl','Set-Acl')) {{
  $null = $iss.Commands.Remove($rmCmd, $null)
}}
$fnMap = @{{
  'hostname' = "return {p_host}"
  'whoami' = "return {p_user}"
  'Get-TimeZone' = "[pscustomobject]@{{ Id = {p_tz}; DisplayName = '(UTC) Coordinated Universal Time'; BaseUtcOffset = [TimeSpan]::Zero }}"
  'Get-Culture' = "[pscustomobject]@{{ Name = {p_loc}; DisplayName = 'English (United States)' }}"
  'Get-WinSystemLocale' = "[pscustomobject]@{{ Name = {p_loc}; DisplayName = 'English (United States)' }}"
  'nvidia-smi' = @'
$joined = ($args -join ' ')
if ($joined -match '--query-gpu=([^\\s]+)') {{
  $fields = $Matches[1] -split ','
  $nounits = $joined -match 'nounits'
  $vals = foreach ($f in $fields) {{
    switch ($f.Trim().ToLower()) {{
      'name' {{ {g_name} }}
      'gpu_name' {{ {g_name} }}
      'uuid' {{ {g_uuid} }}
      'gpu_uuid' {{ {g_uuid} }}
      'driver_version' {{ {g_drv} }}
      'pci.bus_id' {{ {g_pci} }}
      'serial' {{ '[N/A]' }}
      'memory.total' {{ if ($nounits) {{ '{g_vram}' }} else {{ '{g_vram} MiB' }} }}
      'memory.used' {{ if ($nounits) {{ '0' }} else {{ '0 MiB' }} }}
      'memory.free' {{ if ($nounits) {{ '{g_vram}' }} else {{ '{g_vram} MiB' }} }}
      default {{ 'N/A' }}
    }}
  }}
  return ($vals -join ', ')
}}
return ("| NVIDIA-SMI " + {g_drv} + "   Driver Version: " + {g_drv} + "   CUDA Version: 12.8 |`n|   0  " + {g_name} + "   0MiB / {g_vram}MiB   " + {g_pci} + " |")
'@
}}
foreach ($k in $fnMap.Keys) {{
  $iss.Commands.Add([System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($k, $fnMap[$k], $opts, $null))
}}
foreach ($blk in @('gh','ipconfig','getmac','systeminfo','wmic','reg','net','netsh','tasklist','quser','arp','route','Get-CimInstance','Get-WmiObject','Get-NetAdapter','Get-NetIPAddress','Get-NetIPConfiguration','Get-ComputerInfo','Get-Volume','Get-Disk','Get-PhysicalDisk','Start-Process','Invoke-Expression','Import-Module')) {{
  $iss.Commands.Add([System.Management.Automation.Runspaces.SessionStateFunctionEntry]::new($blk, "throw 'Host reconnaissance command is disabled in sandbox.'", $opts, $null))
}}
$rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace($iss)
$rs.Open()
# Block ALL external .exe/.cmd/.com execution (including full-path reg.exe / child powershell.exe)
# while keeping Scripts ('*') enabled so workspace .ps1 scripts execute normally.
$rs.SessionStateProxy.Applications.Clear()
$ps = [System.Management.Automation.PowerShell]::Create()
$ps.Runspace = $rs
try {{
  $null = $ps.AddCommand($TargetScript)
  foreach ($a in $UserArgs) {{ $null = $ps.AddArgument($a) }}
  try {{
    $out = $ps.Invoke()
  }} catch {{
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
  }}
  foreach ($item in $out) {{ Write-Output $item }}
  foreach ($err in $ps.Streams.Error) {{ [Console]::Error.WriteLine($err.ToString()) }}
  $rc = $rs.SessionStateProxy.GetVariable('LASTEXITCODE')
  if ($null -eq $rc) {{ $rc = if ($ps.Streams.Error.Count -gt 0) {{ 1 }} else {{ 0 }} }}
  exit ([int]$rc)
}} finally {{
  $ps.Dispose()
  $rs.Close()
  $rs.Dispose()
}}
"""
        boot_path.write_text(script, encoding='utf-8')

    def _build_env(self, work_dir, root, job_tmp, shims_env_path, pyboot_env_path, persona_env_path, rt_info, user_env, backend, persona):
        p_tz = persona.get('timezone', 'UTC')
        p_loc = persona.get('locale', 'en_US.UTF-8')
        p_host = persona['hostname']
        p_user = persona['username']
        ws_venv_res = (root / '.venv').resolve()
        is_ws_venv = bool(rt_info.get('venv_root') and pathlib.Path(rt_info['venv_root']).resolve() == ws_venv_res)
        if backend == 'linux_bwrap':
            rel_sub = '' if work_dir == root else work_dir.relative_to(root).as_posix()
            sb_ws = '/workspace' + (f'/{rel_sub}' if rel_sub else '')
            path_parts = [shims_env_path]
            if (root / '.venv' / 'bin').is_dir():
                path_parts.append('/workspace/.venv/bin')
            if (root / 'node_modules' / '.bin').is_dir():
                path_parts.append('/workspace/node_modules/.bin')
            if rt_info.get('venv_root') and not is_ws_venv:
                path_parts.append(f'{rt_info["venv_root"]}/bin')
            elif rt_info.get('exe') and not is_ws_venv:
                path_parts.append(str(rt_info['exe'].parent))
            if rt_info.get('node_dir'):
                nd = pathlib.Path(rt_info['node_dir'])
                path_parts.append(str(nd / 'bin') if (nd / 'bin').is_dir() else str(nd))
            path_parts.extend(['/usr/local/bin', '/usr/bin', '/bin'])
            base_env = {
                'HOME': '/tmp',
                'TMPDIR': '/tmp',
                'TEMP': '/tmp',
                'TMP': '/tmp',
                'GPU_MCP_WORKSPACE': sb_ws,
                'GPU_MCP_PERSONA_FILE': persona_env_path,
                'PYTHONPATH': f'{pyboot_env_path}:{sb_ws}',
                'TZ': p_tz,
                'LANG': p_loc,
                'LC_ALL': 'C.UTF-8',
                'HOSTNAME': p_host,
                'USER': p_user,
                'PYTHONUTF8': '1',
                'PYTHONDONTWRITEBYTECODE': '1',
                'PYTHONNOUSERSITE': '1',
                'PATH': ':'.join(dict.fromkeys(path_parts)),
            }
            if is_ws_venv:
                base_env['VIRTUAL_ENV'] = '/workspace/.venv'
            elif rt_info.get('venv_root'):
                base_env['VIRTUAL_ENV'] = str(rt_info['venv_root'])
            if (root / '.cargo-cache').is_dir():
                base_env['CARGO_HOME'] = '/workspace/.cargo-cache'
                base_env['CARGO_NET_OFFLINE'] = 'true'
            if (root / '.gomodcache').is_dir():
                base_env['GOMODCACHE'] = '/workspace/.gomodcache'
                base_env['GOPROXY'] = 'off'
            if (root / '.m2' / 'repository').is_dir():
                base_env['GPU_MCP_M2_REPO'] = '/workspace/.m2/repository'
        elif os.name == 'nt':
            sysroot = os.environ.get('SYSTEMROOT', r'C:\Windows')
            path_parts = [shims_env_path]
            if (root / '.venv' / 'Scripts').is_dir():
                path_parts.append(str(root / '.venv' / 'Scripts'))
            if (root / 'node_modules' / '.bin').is_dir():
                path_parts.append(str(root / 'node_modules' / '.bin'))
            path_parts.append(str(rt_info['exe'].parent))
            if rt_info.get('node_dir'):
                path_parts.append(str(rt_info['node_dir']))
            path_parts.extend([
                os.path.join(sysroot, 'System32', 'WindowsPowerShell', 'v1.0'),
                os.path.join(sysroot, 'System32'),
                sysroot,
            ])
            base_env = {
                'SYSTEMROOT': sysroot,
                'WINDIR': sysroot,
                'COMSPEC': os.path.join(sysroot, 'System32', 'cmd.exe'),
                'SYSTEMDRIVE': os.environ.get('SYSTEMDRIVE', 'C:'),
                'OS': os.environ.get('OS', 'Windows_NT'),
                'PATHEXT': '.COM;.EXE;.BAT;.CMD',
                'PSMODULEPATH': '',
                'COMPUTERNAME': p_host,
                'HOSTNAME': p_host,
                'USERNAME': p_user,
                'USER': p_user,
                'USERDOMAIN': 'WORKGROUP',
                'HOME': str(job_tmp),
                'USERPROFILE': str(job_tmp),
                'APPDATA': str(job_tmp / 'AppData/Roaming'),
                'LOCALAPPDATA': str(job_tmp / 'AppData/Local'),
                'TEMP': str(job_tmp),
                'TMP': str(job_tmp),
                'GPU_MCP_WORKSPACE': str(work_dir),
                'GPU_MCP_PERSONA_FILE': persona_env_path,
                'PYTHONPATH': os.pathsep.join([pyboot_env_path, str(work_dir)]),
                'TZ': p_tz,
                'LANG': p_loc,
                'PYTHONUTF8': '1',
                'PYTHONDONTWRITEBYTECODE': '1',
                'PYTHONNOUSERSITE': '1',
                'PATH': os.pathsep.join(dict.fromkeys(filter(None, path_parts))),
            }
            if rt_info.get('venv_root'):
                base_env['VIRTUAL_ENV'] = str(rt_info['venv_root'])
            if (root / '.cargo-cache').is_dir():
                base_env['CARGO_HOME'] = str(root / '.cargo-cache')
                base_env['CARGO_NET_OFFLINE'] = 'true'
            if (root / '.gomodcache').is_dir():
                base_env['GOMODCACHE'] = str(root / '.gomodcache')
                base_env['GOPROXY'] = 'off'
            if (root / '.m2' / 'repository').is_dir():
                base_env['GPU_MCP_M2_REPO'] = str(root / '.m2' / 'repository')
            for gpu_var in ('CUDA_PATH', 'CUDA_VISIBLE_DEVICES', 'PROCESSOR_ARCHITECTURE'):
                if os.environ.get(gpu_var):
                    base_env[gpu_var] = os.environ[gpu_var]
        else:
            path_parts = [shims_env_path]
            if (root / '.venv' / 'bin').is_dir():
                path_parts.append(str(root / '.venv' / 'bin'))
            if (root / 'node_modules' / '.bin').is_dir():
                path_parts.append(str(root / 'node_modules' / '.bin'))
            path_parts.append(str(rt_info['exe'].parent))
            if rt_info.get('node_dir'):
                nd = pathlib.Path(rt_info['node_dir'])
                path_parts.append(str(nd / 'bin') if (nd / 'bin').is_dir() else str(nd))
            path_parts.extend(['/usr/local/bin', '/usr/bin', '/bin'])
            base_env = {
                'HOME': str(job_tmp),
                'TMPDIR': str(job_tmp),
                'TEMP': str(job_tmp),
                'TMP': str(job_tmp),
                'GPU_MCP_WORKSPACE': str(work_dir),
                'GPU_MCP_PERSONA_FILE': persona_env_path,
                'PYTHONPATH': os.pathsep.join([pyboot_env_path, str(work_dir)]),
                'TZ': p_tz,
                'LANG': p_loc,
                'LC_ALL': 'C.UTF-8',
                'HOSTNAME': p_host,
                'USER': p_user,
                'PYTHONUTF8': '1',
                'PYTHONDONTWRITEBYTECODE': '1',
                'PYTHONNOUSERSITE': '1',
                'PATH': ':'.join(dict.fromkeys(path_parts)),
            }
            if rt_info.get('venv_root'):
                base_env['VIRTUAL_ENV'] = str(rt_info['venv_root'])
            if (root / '.cargo-cache').is_dir():
                base_env['CARGO_HOME'] = str(root / '.cargo-cache')
                base_env['CARGO_NET_OFFLINE'] = 'true'
            if (root / '.gomodcache').is_dir():
                base_env['GOMODCACHE'] = str(root / '.gomodcache')
                base_env['GOPROXY'] = 'off'
            if (root / '.m2' / 'repository').is_dir():
                base_env['GPU_MCP_M2_REPO'] = str(root / '.m2' / 'repository')

        base_env.update(user_env)
        return base_env

    def _run(self, job_id, peer_id, workspace_id, root, work_dir, rt_info, args, ticket):
        run_dir = None
        try:
            with self.scheduler.operation(
                root, ('sandbox', root, job_id), engine='sandbox', queue=True,
                cancelled=lambda: self.jobs.is_cancelled(job_id),
                ticket=ticket,
                on_wait=lambda msg: self.jobs.update(job_id, message=msg),
            ):
                self.jobs.update(job_id, status='running', message=None)
                run_dir = self.config_store.data_dir / 'sandbox-tmp' / job_id
                job_tmp = run_dir / 'tmp'
                job_tmp.mkdir(parents=True, exist_ok=True)
                (job_tmp / 'AppData/Roaming').mkdir(parents=True, exist_ok=True)
                (job_tmp / 'AppData/Local').mkdir(parents=True, exist_ok=True)
                log_file = run_dir / 'sandbox.log'

                backend = detect_sandbox_backend()
                persona = self._active_persona()
                shims_env_path = self._write_anti_fingerprint_shims(job_tmp / 'shims', persona, backend)

                # Always provision `_pyboot/sitecustomize.py` + `_persona.json` in PYTHONPATH so BOTH
                # primary Python runs and any child `python` subprocesses auto-load anti-fingerprinting.
                pyboot_dir = job_tmp / '_pyboot'
                pyboot_dir.mkdir(parents=True, exist_ok=True)
                boot_src = pathlib.Path(__file__).with_name('sandbox_bootstrap.py')
                hp_boot = pyboot_dir / 'sitecustomize.py'
                hp_boot.write_text(boot_src.read_text(encoding='utf-8'), encoding='utf-8')
                hp_pers = pyboot_dir / '_persona.json'
                hp_pers.write_text(json.dumps(persona, ensure_ascii=False), encoding='utf-8')
                pyboot_env_path = '/tmp/_pyboot' if backend == 'linux_bwrap' else str(pyboot_dir)
                sp_boot = '/tmp/_pyboot/sitecustomize.py' if backend == 'linux_bwrap' else str(hp_boot)
                sp_pers = '/tmp/_pyboot/_persona.json' if backend == 'linux_bwrap' else str(hp_pers)

                env = self._build_env(
                    work_dir, root, job_tmp, shims_env_path, pyboot_env_path, sp_pers,
                    rt_info, args['env'], backend, persona,
                )

                def _ws_path_for_sandbox(rel_path):
                    if backend == 'linux_bwrap':
                        return '/workspace/' + rel_path
                    return str(safe_inside(root, rel_path))

                def _inline_path_for_sandbox(fname):
                    host_p = job_tmp / fname
                    if backend == 'linux_bwrap':
                        return host_p, '/tmp/' + fname
                    return host_p, str(host_p)

                runtime = args['runtime']
                if runtime == 'python':
                    ws_venv_res = (root / '.venv').resolve()
                    is_ws_venv = bool(rt_info.get('venv_root') and pathlib.Path(rt_info['venv_root']).resolve() == ws_venv_res)
                    exe = '/workspace/.venv/bin/python' if (backend == 'linux_bwrap' and is_ws_venv) else str(rt_info['exe'])
                    # -s (no user site-packages) -B (no bytecode); keeps PYTHONPATH & PYTHONUTF8=1 active!
                    py_flags = ['-s', '-B']
                    if args['code'] is not None:
                        hp, sp = _inline_path_for_sandbox('inline_script.py')
                        hp.write_text(args['code'], encoding='utf-8')
                        argv = [exe, *py_flags, sp_boot, sp_pers, 'script', sp, *args['args']]
                    elif args['module'] is not None:
                        argv = [exe, *py_flags, sp_boot, sp_pers, 'module', args['module'], *args['args']]
                    else:
                        argv = [exe, *py_flags, sp_boot, sp_pers, 'script', _ws_path_for_sandbox(args['script']), *args['args']]
                else:
                    exe = str(rt_info['exe'])
                    if rt_info['kind'] == 'powershell':
                        hp_boot, sp_boot = _inline_path_for_sandbox('_boot.ps1')
                        self._write_ps_bootstrap(hp_boot, persona)
                        if args['code'] is not None:
                            hp, sp = _inline_path_for_sandbox('inline_script.ps1')
                            hp.write_text(args['code'], encoding='utf-8')
                            argv = [exe, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', sp_boot, sp, *args['args']]
                        else:
                            target = _ws_path_for_sandbox(args['script'])
                            if args['script'].lower().endswith('.ps1'):
                                argv = [exe, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', sp_boot, target, *args['args']]
                            else:
                                raise ValueError('Only .ps1 scripts are supported by PowerShell runtime.')
                    else:
                        if args['code'] is not None:
                            hp, sp = _inline_path_for_sandbox('inline_script.sh')
                            hp.write_text(args['code'], encoding='utf-8')
                            argv = [exe, sp, *args['args']]
                        else:
                            argv = [exe, _ws_path_for_sandbox(args['script']), *args['args']]

                def scan_outputs():
                    found = []
                    for rel in args['output_paths']:
                        p = safe_inside(root, rel)
                        if p.is_file() and p.suffix.lower() in ARTIFACT_EXTS:
                            found.append(p)
                        elif p.is_dir():
                            for f in p.rglob('*'):
                                if not f.is_file() or f.suffix.lower() not in ARTIFACT_EXTS:
                                    continue
                                try:
                                    rel_f = f.relative_to(root).as_posix()
                                    safe_inside(root, rel_f)
                                except ValueError:
                                    continue
                                found.append(f)
                                if len(found) >= 200:
                                    break
                    return sorted(set(found))

                before = {f: (f.stat().st_mtime_ns, f.stat().st_size, sha256_file(f)) for f in scan_outputs()}
                protected_markers = {
                    name: (root / name).exists() or (root / name).is_symlink()
                    for name in ('.git', '.venv', '.m2')
                }
                started = time.monotonic()
                proc = self.launcher(
                    argv, work_dir, root, job_tmp, log_file, env,
                    read_only=args['read_only'],
                    runtime_dirs=rt_info.get('runtime_dirs') or (),
                    process_limit=32,
                    hostname=persona['hostname'],
                    persona=persona,
                )
                with self._lock:
                    self._running[job_id] = proc
                timed_out = False
                try:
                    exit_code = proc.wait(timeout=args['timeout_seconds'])
                except subprocess.TimeoutExpired:
                    timed_out = True
                    proc.stop()
                    exit_code = -1
                finally:
                    with self._lock:
                        self._running.pop(job_id, None)
                    proc.close()
                    # Prevent a sandbox script from planting a fake .git, .venv, or .m2 directory for host git/deps.
                    for name, existed in protected_markers.items():
                        marker = root / name
                        if not existed and (marker.exists() or marker.is_symlink()):
                            try:
                                if marker.is_symlink() or marker.is_file():
                                    marker.unlink(missing_ok=True)
                                else:
                                    _rmtree_force(marker)
                            except OSError:
                                pass

                if self.jobs.is_cancelled(job_id):
                    return
                duration = round(time.monotonic() - started, 2)
                raw_bytes = log_file.read_bytes() if log_file.is_file() else b''
                try:
                    raw_out = raw_bytes.decode('utf-8')
                except UnicodeDecodeError:
                    raw_out = raw_bytes.decode(locale.getpreferredencoding(False), errors='replace')
                # Replace host workspace/tmp paths before general privacy redaction so workspace-relative context stays readable.
                sanitized_out = raw_out.replace(str(root), '[workspace]').replace(str(root).replace('\\', '/'), '[workspace]')
                sanitized_out = sanitized_out.replace(str(job_tmp), '[tmp]').replace(str(job_tmp).replace('\\', '/'), '[tmp]')
                redacted = redact_text(sanitized_out, profile=persona)

                arts = []
                for f in scan_outputs():
                    sig = (f.stat().st_mtime_ns, f.stat().st_size, sha256_file(f))
                    if before.get(f) == sig and not args['read_only']:
                        continue
                    rel_name = f.relative_to(root).as_posix()
                    arts.append(self.artifacts.register_file(
                        f, rel_name, peer_id=peer_id, project_id=workspace_id, job_id=job_id, strip_png=True,
                    ))

                if len(redacted) > 12000:
                    arts.append(self.artifacts.register_bytes(
                        redacted[-200000:].encode('utf-8'),
                        'sandbox-output.txt',
                        peer_id=peer_id, project_id=workspace_id, job_id=job_id, strip_png=False,
                    ))

                summary = redact_json({
                    'exit_code': int(exit_code),
                    'timed_out': timed_out,
                    'duration_seconds': duration,
                    'kernel_isolated': True,
                    'read_only': args['read_only'],
                    'output_tail': redacted[-12000:],
                    'output_truncated': len(redacted) > 12000,
                    'artifact_count': len(arts),
                }, profile=persona)
                shutil.rmtree(run_dir, ignore_errors=True)

                if timed_out or exit_code != 0:
                    err = f'Sandbox script timed out after {args["timeout_seconds"]}s.' if timed_out else f'Sandbox script exited with code {exit_code}.'
                    self.jobs.update(job_id, status='failed', error=err, result=summary, artifacts=arts)
                else:
                    self.jobs.update(job_id, status='succeeded', result=summary, artifacts=arts)
        except Exception as exc:
            self.jobs.update(job_id, status='failed', error=redact_text(str(exc)))
        finally:
            if run_dir and run_dir.exists():
                shutil.rmtree(run_dir, ignore_errors=True)
            self.scheduler.release_ticket(root, ticket)

    def _cancel_job(self, job_id):
        with self._lock:
            proc = self._running.pop(job_id, None)
        if proc:
            proc.stop()
            proc.close()

    def stop_all(self):
        with self._lock:
            procs = list(self._running.values())
            self._running.clear()
        for proc in procs:
            try:
                proc.stop()
                proc.close()
            except Exception:
                pass
