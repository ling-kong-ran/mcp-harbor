"""Managed Unity Editor + official Unity CLI MCP adapter with cached tool discovery."""
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import logging
import os
import pathlib
import re
import subprocess
import threading
import urllib.request
import uuid

from gpu_mcp.privacy import redact_json, redact_text
from gpu_mcp.process import ManagedProcess
from gpu_mcp.workspace import clean_relative, find_engine_subdir, safe_inside

EXCLUDED = 'exec,script.eval,script.eval_file,system.*,environment.*,network.*,auth.*,account.*,license.*,desktop.*'
DENIED_RE = re.compile(
    r'(?:^|[._ /-])(?:exec|shell|eval|eval_file|environment|system|network|auth|account|license|desktop)(?:$|[._ /-])',
    re.I,
)
DENIED_NAMES = frozenset({'batch', 'invoke_menu', 'run_audit', 'resolve'})
CAPTURE_PATHS = {
    'game_view': 'save_path',
    'scene_view': 'save_path',
    'screenshot': 'output',
    'editor_element': 'output',
    'runtime_element': 'output',
}
COMPILER_ERROR_RE = re.compile(
    r'^(?P<path>(?:Assets|Packages|Library[\\/]PackageCache)[\\/][^:\r\n]+?\.cs)'
    r'\((?P<line>\d{1,8})(?:,(?P<column>\d{1,8}))?\):\s+error\s+'
    r'(?P<code>CS\d{4,5}):\s+(?P<message>.+)$',
    re.I,
)


def _qtool(name, desc, props=None, req=None):
    return {
        'name': name,
        'description': desc,
        'inputSchema': {
            'type': 'object',
            'properties': props or {},
            'required': req or [],
            'additionalProperties': False,
        },
    }


QUALIFIED_TOOLS = [
    _qtool('console.get', 'Read compile errors and console entries.', {
        'tail': {'type': 'integer', 'description': 'Most recent entries (1..200).'},
        'level': {'type': 'string', 'enum': ['log', 'warn', 'error']},
        'since': {'type': 'integer'},
        'since_session': {'type': 'string'},
    }),
    _qtool('console.status', 'Read compilation and console error counts.'),
    _qtool('test.list', 'List project tests.', {'mode': {'type': 'string', 'enum': ['all', 'editor', 'playmode']}}),
    _qtool('test.run', 'Start project tests asynchronously. Poll test.status.', {
        'mode': {'type': 'string', 'enum': ['all', 'editor', 'playmode']},
        'filter': {'type': 'string'},
        'filter_type': {'type': 'string', 'enum': ['testName', 'assembly', 'category']},
        'include_explicit': {'type': 'boolean'},
    }),
    _qtool('test.status', 'Read async Unity test results.'),
    _qtool('build.run', 'Validate or start an async Player build under Builds/.', {
        'target': {'type': 'string'},
        'outputPath': {'type': 'string'},
        'profileName': {'type': 'string'},
        'options': {'type': 'array', 'items': {'type': 'string'}},
        'scenes': {'type': 'array', 'items': {'type': 'string'}},
        'confirm': {'type': 'boolean'},
        'dry_run': {'type': 'boolean'},
    }),
    _qtool('build.status', 'Read Unity build status and report.'),
    _qtool('package.list', 'List installed Unity packages.'),
    _qtool('package.search', 'Search local offline Unity package cache.', {
        'query': {'type': 'string'}, 'offline': {'type': 'boolean'},
    }, ['query']),
    _qtool('package.status', 'Read last package operation status.'),
]
QUALIFIED_BY_NAME = {t['name']: t for t in QUALIFIED_TOOLS}
QUALIFIED_KEY_RE = re.compile(r'^[A-Za-z0-9_-]{1,64}$')


def _validate_qualified_args(name, args, unity_root):
    spec = QUALIFIED_BY_NAME.get(name)
    if not spec:
        raise ValueError(f'Unknown Unity CLI command: {name}')
    if not isinstance(args, dict):
        raise ValueError('Unity tool arguments must be a JSON object.')
    schema = spec['inputSchema']
    props = schema.get('properties', {})
    req = schema.get('required', [])
    missing = [k for k in req if k not in args]
    if missing:
        raise ValueError(f'Missing required arguments for {name}: {", ".join(missing)}')
    extra = set(args) - set(props)
    if extra:
        raise ValueError(f'Unexpected arguments for {name}: {", ".join(sorted(extra))}')

    validated = {}
    for k, v in args.items():
        if not QUALIFIED_KEY_RE.fullmatch(k):
            raise ValueError(f'Invalid argument key: {k}')
        pspec = props[k]
        ptype = pspec.get('type')
        if ptype == 'string':
            if not isinstance(v, str) or len(v) > 4096 or '\x00' in v:
                raise ValueError(f'Argument "{k}" must be a clean string.')
            if 'enum' in pspec and v not in pspec['enum']:
                raise ValueError(f'Invalid value for "{k}"; allowed: {", ".join(pspec["enum"])}')
        elif ptype == 'integer':
            if type(v) is not int:
                raise ValueError(f'Argument "{k}" must be an integer.')
        elif ptype == 'boolean':
            if type(v) is not bool:
                raise ValueError(f'Argument "{k}" must be a boolean.')
        elif ptype == 'array':
            if not isinstance(v, list) or len(v) > 128 or any(not isinstance(x, str) or len(x) > 1024 or '\x00' in x for x in v):
                raise ValueError(f'Argument "{k}" must be a list of <= 128 clean strings.')
        validated[k] = v

    if name == 'console.get':
        if 'tail' in validated and not (1 <= validated['tail'] <= 200):
            raise ValueError('console.get tail must be 1..200.')
        if 'since' in validated and validated['since'] < 0:
            raise ValueError('console.get since must be >= 0.')
    elif name == 'package.search':
        validated['offline'] = True
    elif name == 'build.run':
        if unity_root is None:
            raise ValueError('Unity project root is not initialized.')
        builds_root = safe_inside(unity_root, 'Builds', allow_internal=True)
        raw_out = validated.get('outputPath')
        if raw_out is not None:
            norm = raw_out.strip()
            if not norm or '\\' in norm or ':' in norm or norm.startswith('/'):
                raise ValueError('build.run outputPath must be a clean relative path under Builds/.')
            sub = norm[len('Builds/'):] if norm.startswith('Builds/') else norm
            dest = safe_inside(builds_root, sub, allow_internal=True)
            if dest == builds_root:
                raise ValueError('build.run outputPath must specify a target inside Builds/.')
            validated['outputPath'] = 'Builds/' + dest.relative_to(builds_root).as_posix()
        else:
            validated['outputPath'] = 'Builds/Player.exe'
        if 'scenes' in validated:
            for sc in validated['scenes']:
                safe_inside(unity_root, sc)
    return validated


def _normalize_subdir(val):
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError('project_subdir must be a project-relative directory path.')
    cleaned = val.strip().rstrip('/')
    return '' if cleaned in ('', '.') else clean_relative(cleaned)


def _compile_diagnostic(log_path):
    if not log_path or not pathlib.Path(log_path).is_file():
        return None
    try:
        with pathlib.Path(log_path).open('rb') as stream:
            end = stream.seek(0, os.SEEK_END)
            start = max(0, end - 256 * 1024)
            stream.seek(start)
            tail = stream.read(end - start)
    except OSError:
        return None
    if start:
        tail = tail.partition(b'\n')[2]
    entries = []
    seen = set()
    for line in reversed(tail.decode('utf-8', errors='replace').splitlines()):
        m = COMPILER_ERROR_RE.fullmatch(line)
        if not m:
            continue
        f = m.groupdict()
        rel = f['path'].replace('\\', '/')
        entry = {
            'path': redact_text(rel),
            'line': int(f['line']),
            'column': int(f['column']) if f['column'] else None,
            'code': f['code'].upper(),
            'message': redact_text(f['message'][:800]),
        }
        key = tuple(entry.values())
        if key not in seen:
            seen.add(key)
            entries.append(entry)
        if len(entries) >= 20:
            break
    return {'code': 'compile_errors', 'entries': entries[::-1]} if entries else None


@contextmanager
def _startup_lock(root):
    lock_file = safe_inside(root, 'Temp/UnityLockfile', allow_internal=True)
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel.CreateFileW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.CreateFileW(str(lock_file), 0xC0000000, 0, None, 4, 0x80, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ValueError('Unity project is locked by another running Editor.')
        try:
            yield
        finally:
            kernel.CloseHandle(handle)
    else:
        import fcntl
        with lock_file.open('a+b') as fp:
            try:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise ValueError('Unity project is locked by another running Editor.') from None
            try:
                yield
            finally:
                fcntl.flock(fp.fileno(), fcntl.LOCK_UN)


def _preserve_backups(root):
    with _startup_lock(root):
        src = safe_inside(root, 'Temp/__Backupscenes', allow_internal=True)
        if not src.is_dir():
            return 0
        backups = [p for p in src.rglob('*.backup') if p.is_file()]
        if not backups:
            return 0
        parent = safe_inside(root, 'Assets/_Recovery', allow_internal=True)
        parent.mkdir(parents=True, exist_ok=True)
        dst = parent / ('gpumcp-' + uuid.uuid4().hex[:12])
        src.rename(dst)
        for rel in backups:
            moved = dst / rel.relative_to(src)
            renamed = moved.with_suffix('.unity')
            if moved.exists() and not renamed.exists():
                moved.rename(renamed)
        return len(backups)


class _UnitySession:
    def __init__(self, engine, session_dir):
        self.engine = engine
        self.session_dir = pathlib.Path(session_dir)
        self.editor = None
        self.project_id = None
        self.subdir = None
        self.unity_root = None
        self.editor_log = None
        self.rpc_proc = None
        self._rpc_job = None
        self._rpc_kernel = None
        self.pipeline_ready = False
        self._cached_tools = None
        self.pending = {}
        self.next_id = 0
        self.lock = threading.RLock()
        self.write_lock = threading.Lock()

    def _env(self):
        env = {
            k: v for k, v in os.environ.items()
            if not any(s in k.upper() for s in ('TOKEN', 'SECRET', 'PASSWORD', 'CREDENTIAL', 'API_KEY', 'CLAUDE_', 'ORCA_', 'PROXY'))
        }
        if os.name == 'nt' and not env.get('ALLUSERSPROFILE'):
            env['ALLUSERSPROFILE'] = os.environ.get('PROGRAMDATA') or r'C:\ProgramData'
        for k, sub in (('TEMP', 'temp'), ('TMP', 'temp'), ('UPM_CACHE_ROOT', 'upm'), ('ASSETSTORE_CACHE_PATH', 'assets')):
            d = self.session_dir / sub
            d.mkdir(parents=True, exist_ok=True)
            env[k] = str(d)
        env.update(
            TZ='UTC', UNITY_NO_CONSENT_PROMPT='1', UNITY_NO_CRASH_REPORT='1',
            UNITY_NO_AGENT_HINTS='1', UNITY_NO_AUTH_BROKER='1', UNITY_NO_EDITOR_IDENTITY_SERVER='1',
        )
        env.pop('UNITY_MCP_DESKTOP_FALLBACK', None)
        return env

    def _close_rpc(self):
        self.pipeline_ready = False
        self._cached_tools = None
        job, self._rpc_job = self._rpc_job, None
        kernel, self._rpc_kernel = self._rpc_kernel, None
        proc, self.rpc_proc = self.rpc_proc, None
        if job and kernel:
            try:
                kernel.TerminateJobObject(job, 1)
            except Exception:
                pass
            try:
                kernel.CloseHandle(job)
            except Exception:
                pass
        if proc:
            try:
                if proc.stdin:
                    proc.stdin.close()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
            finally:
                if proc.stdout:
                    proc.stdout.close()

    def _read_loop(self, proc):
        try:
            for line in proc.stdout:
                try:
                    reply = json.loads(line)
                except (ValueError, UnicodeError):
                    continue
                slot = self.pending.get(reply.get('id'))
                if slot:
                    slot['value'] = reply
                    slot['event'].set()
        finally:
            for slot in list(self.pending.values()):
                if slot['proc'] is proc:
                    slot['event'].set()

    def _send(self, method, params=None, notify=False):
        with self.write_lock:
            self.next_id += 1
            ident = self.next_id
            slot = {'event': threading.Event(), 'value': None, 'proc': self.rpc_proc}
            if not notify:
                self.pending[ident] = slot
            req = {'jsonrpc': '2.0', 'method': method, 'params': params or {}}
            if not notify:
                req['id'] = ident
            try:
                self.rpc_proc.stdin.write((json.dumps(req) + '\n').encode('utf-8'))
                self.rpc_proc.stdin.flush()
            except (OSError, ValueError):
                self.pending.pop(ident, None)
                raise
        if notify:
            return {}
        try:
            if not slot['event'].wait(180) or slot['value'] is None:
                raise ValueError('Unity MCP request timed out.')
            if 'error' in slot['value']:
                msg = slot['value']['error'].get('message', 'Unity rejected request.') if isinstance(slot['value']['error'], dict) else 'Unity rejected request.'
                raise ValueError(redact_text(str(msg)[:800]))
            return slot['value'].get('result', {})
        finally:
            self.pending.pop(ident, None)

    def _ensure_rpc(self):
        if not self.editor or self.editor.poll() is not None:
            raise ValueError('Start Unity with unity_session(action="start") first.')
        self.engine.guard.require('unity')
        self.engine.guard.require('unity-cli')
        if self.rpc_proc and self.rpc_proc.poll() is None:
            return
        cli_exe = self.engine.cli_executable()
        if not cli_exe or not pathlib.Path(cli_exe).is_file():
            raise ValueError('unity_cli_executable is not configured locally.')
        self.rpc_proc = subprocess.Popen(
            [cli_exe, 'mcp', '--project-path', str(self.unity_root), '--exclude-tools', EXCLUDED],
            cwd=self.unity_root, env=self._env(),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            creationflags=0x08000000 if os.name == 'nt' else 0,
        )
        if os.name == 'nt':
            try:
                import ctypes
                import ctypes.wintypes as _w
                from gpu_mcp.process import _JOBOBJECT_EXTENDED_LIMIT_INFORMATION
                kernel = ctypes.WinDLL('kernel32', use_last_error=True)
                kernel.CreateJobObjectW.restype = _w.HANDLE
                kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, _w.LPCWSTR]
                kernel.SetInformationJobObject.argtypes = [_w.HANDLE, ctypes.c_int, ctypes.c_void_p, _w.DWORD]
                kernel.AssignProcessToJobObject.argtypes = [_w.HANDLE, _w.HANDLE]
                kernel.CloseHandle.argtypes = [_w.HANDLE]
                kernel.TerminateJobObject.argtypes = [_w.HANDLE, _w.UINT]
                job = kernel.CreateJobObjectW(None, None)
                if job:
                    limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
                    limits.BasicLimitInformation.LimitFlags = 0x2000 | 0x8
                    limits.BasicLimitInformation.ActiveProcessLimit = 16
                    if (kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
                            and kernel.AssignProcessToJobObject(job, _w.HANDLE(int(self.rpc_proc._handle)))):
                        self._rpc_job = job
                        self._rpc_kernel = kernel
                    else:
                        kernel.CloseHandle(job)
            except Exception:
                logging.debug('Could not attach Unity CLI RPC process to Windows Job Object')
        threading.Thread(target=self._read_loop, args=(self.rpc_proc,), daemon=True).start()
        self._send('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'gpu-mcp-v2', 'version': '2.0'}})
        self._send('notifications/initialized', notify=True)

    def start(self, project_id, unity_root, rel_subdir):
        with self.lock:
            self.engine.guard.require('unity')
            self.engine.guard.require('unity-cli')
            if self.editor and self.editor.poll() is None:
                return {'started': True, 'already_running': True, 'project_id': project_id, 'project_subdir': self.subdir or ''}
            if self.editor:
                self.editor.close()
                self.editor = None
            self._close_rpc()
            exe = self.engine.executable()
            if not exe or not pathlib.Path(exe).is_file():
                raise ValueError('unity_executable is not configured locally.')
            self.session_dir.mkdir(parents=True, exist_ok=True)
            log = self.session_dir / 'editor.log'
            if log.is_file():
                try:
                    log.replace(log.with_name('editor.previous.log'))
                except OSError:
                    pass
            self.editor_log = log
            recovered = _preserve_backups(unity_root)
            args = [
                exe, '-projectPath', str(unity_root), '-automated', '-upmNoDefaultPackages',
                '-logFile', str(log), '-force-d3d11', '-job-worker-count', '4',
            ]
            self.editor = self.engine.process_factory(args, unity_root, log, self._env(), show_window=True, process_limit=128)
            self.project_id = project_id
            self.subdir = rel_subdir
            self.unity_root = unity_root
            return {
                'started': True,
                'project_id': project_id,
                'project_subdir': rel_subdir,
                'ready': False,
                'recovered_scenes': recovered,
                'next': 'Poll unity_session(action="state") until ready=true, then call unity_tools.',
            }

    def state(self):
        if not self.editor or self.editor.poll() is not None:
            return {'running': False, 'ready': False, 'state': 'not_running'}
        res = {'running': True, 'ready': False, 'state': 'unreachable'}
        try:
            desc = safe_inside(self.unity_root, 'Library/Pipeline/.unity-pipeline-port', allow_internal=True)
            if desc.is_file() and desc.stat().st_size <= 65536:
                data = json.loads(desc.read_text(encoding='utf-8'))
                if data.get('pid') == self.editor.process.pid and pathlib.Path(data.get('projectPath', '')).resolve() == self.unity_root.resolve():
                    port = data.get('port')
                    tok = data.get('evalToken', '')
                    if type(port) is int and 1 <= port <= 65535 and tok:
                        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                        req = urllib.request.Request(f'http://127.0.0.1:{port}/api/status', headers={'Authorization': 'Bearer ' + tok})
                        with opener.open(req, timeout=3) as resp:
                            val = json.loads(resp.read(65536))
                        st = val.get('status', 'unavailable')
                        res.update(state=st, ready=(st == 'ready'))
                        if isinstance(val.get('dialog'), dict):
                            res['dialog'] = redact_json({k: val['dialog'][k] for k in ('title', 'message', 'buttons') if k in val['dialog']})
        except Exception:
            pass
        if res['state'] in ('unreachable', 'error', 'unavailable'):
            diag = _compile_diagnostic(self.editor_log)
            if diag:
                res.update(state='error', diagnostic=diag)
        return res

    def stop(self):
        with self.lock:
            self._close_rpc()
            if self.editor:
                self.editor.stop()
                self.editor.close()
            self.editor = None
            self.project_id = None
            self.subdir = None
            self.unity_root = None
            return {'stopped': True}

    def get_tools(self, *, refresh=False):
        with self.lock:
            health = self.state()
            diag = health.get('diagnostic')
            if diag and diag['code'] == 'compile_errors':
                return QUALIFIED_TOOLS, False, diag
            if self._cached_tools is not None and not refresh:
                return list(self._cached_tools), self.pipeline_ready, None
            self._ensure_rpc()
            raw_cat = self._send('tools/list').get('tools', [])
            counts = Counter(e.get('name', '') for e in raw_cat)
            tools = []
            for entry in raw_cat:
                name = entry.get('name', '')
                if counts[name] != 1 or DENIED_RE.search(name) or name in DENIED_NAMES:
                    continue
                tools.append(redact_json({k: entry[k] for k in ('name', 'description', 'inputSchema') if k in entry}))
            self.pipeline_ready = any(t['name'] != 'unity-cli-status' for t in tools)
            combined = sorted(tools + QUALIFIED_TOOLS, key=lambda t: t['name'])
            self._cached_tools = combined
            return list(combined), self.pipeline_ready, None

    def _invoke_qualified(self, name, args, diag=None):
        validated = _validate_qualified_args(name, args, self.unity_root)
        if diag is not None and name in ('console.get', 'console.status'):
            entries = diag['entries']
            if name == 'console.get':
                return {'source': 'startup_compile', 'entries': entries[-validated.get('tail', 20):]}
            return {'source': 'startup_compile', 'error_count': len(entries)}
        cli_exe = self.engine.cli_executable()
        cmd = [cli_exe, 'command', *name.split('.'), '--project-path', str(self.unity_root), '--result-only', '--format', 'json', '--timeout', '65']
        for k, v in validated.items():
            cmd.append(f'--{k}=' + (v if isinstance(v, str) else json.dumps(v, separators=(',', ':'))))
        proc = subprocess.run(
            cmd, cwd=self.unity_root, env=self._env(),
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=75,
            creationflags=0x08000000 if os.name == 'nt' else 0,
        )
        try:
            data = json.loads(proc.stdout)
        except ValueError:
            raise ValueError(f'Unity command failed: {redact_text((proc.stderr or proc.stdout)[:400])}') from None
        return redact_json(data)

    def call_tool(self, name, arguments=None, *, peer_id='local'):
        if not isinstance(name, str) or DENIED_RE.search(name) or name in DENIED_NAMES:
            raise ValueError('This Unity tool is not exposed.')
        arguments = arguments or {}
        if not isinstance(arguments, dict) or len(json.dumps(arguments)) > 65536:
            raise ValueError('arguments must be a JSON object under 64 KB.')
        health = self.state()
        if health.get('state') == 'blocked_by_dialog':
            raise ValueError('Unity is blocked by a dialog; inspect state or call unity_session(action="recover", discard_changes=true).')
        diag = health.get('diagnostic')
        if diag and diag['code'] == 'compile_errors':
            if name in ('console.get', 'console.status'):
                return self._invoke_qualified(name, arguments, diag=diag)
            raise ValueError('Unity project has C# compile errors; inspect console.get or unity_session(action="state").')

        with self.lock:
            tools, _, _ = self.get_tools(refresh=False)
            names = {t['name'] for t in tools}
            if name not in names:
                tools, _, _ = self.get_tools(refresh=True)
                names = {t['name'] for t in tools}
                if name not in names:
                    raise ValueError(f'Unknown Unity tool "{name}". Call unity_tools first.')
            if name in QUALIFIED_BY_NAME:
                return self._invoke_qualified(name, arguments)
            if name in CAPTURE_PATHS:
                key = CAPTURE_PATHS[name]
                rel = arguments.get(key) or f'Assets/Screenshots/{uuid.uuid4().hex[:12]}.png'
                if key == 'save_path' and rel.split('/')[0] not in ('Assets', 'Packages'):
                    rel = 'Assets/' + rel
                dest = safe_inside(self.unity_root, rel)
                dest.parent.mkdir(parents=True, exist_ok=True)
                call_args = {**arguments, key: str(dest) if name == 'runtime_element' else rel}
                if key == 'save_path':
                    call_args['include_inline_image'] = False
                reply = self._send('tools/call', {'name': name, 'arguments': call_args})
                if reply.get('isError') or not dest.is_file():
                    raise ValueError('Unity capture failed to write screenshot.')
                art = self.engine.artifacts.register_file(
                    dest, dest.name, peer_id=peer_id, project_id=self.project_id, strip_png=True,
                )
                return {'captured': True, 'path': rel, 'artifact': art}
            return redact_json(self._send('tools/call', {'name': name, 'arguments': arguments}))


class UnityEngine:
    """Multi-project coordinator for managed Unity Editors."""

    def __init__(self, config_store, workspaces, artifacts, scheduler, guard, process_factory=ManagedProcess):
        self.config_store = config_store
        self.workspaces = workspaces
        self.artifacts = artifacts
        self.scheduler = scheduler
        self.guard = guard
        self.process_factory = process_factory
        self._lock = threading.RLock()
        self.sessions = {}  # resolved_unity_root -> _UnitySession
        self.active_subdirs = {}

    def executable(self):
        with self.config_store.lock:
            return self.config_store.data.get('engines', {}).get('unity_executable', '')

    def cli_executable(self):
        with self.config_store.lock:
            return self.config_store.data.get('engines', {}).get('unity_cli_executable', '')

    def status(self):
        exe = self.executable()
        cli = self.cli_executable()
        installed = bool(exe) and pathlib.Path(exe).is_file()
        cli_ok = bool(cli) and pathlib.Path(cli).is_file()
        with self._lock:
            active = [s for s in self.sessions.values() if s.editor and s.editor.poll() is None]
        return {
            'engine': 'unity',
            'installed': installed,
            'cli_installed': cli_ok,
            'network_isolated': bool(installed and cli_ok and self.guard.ready('unity') and self.guard.ready('unity-cli')),
            'running': len(active),
            'connected': any(s.pipeline_ready for s in active),
        }

    def _resolve_unity_root(self, project_id, project_subdir=None, *, peer=None):
        _, repo_root = self.workspaces.resolve(project_id, peer=peer)
        key = (repo_root, project_id)
        if project_subdir is not None:
            uroot, rel = find_engine_subdir(repo_root, 'unity', _normalize_subdir(project_subdir))
        elif key in self.active_subdirs:
            rel = self.active_subdirs[key]
            uroot = safe_inside(repo_root, rel) if rel else repo_root
        else:
            uroot, rel = find_engine_subdir(repo_root, 'unity', None)
        if not all((uroot / d).is_dir() for d in ('Assets', 'Packages', 'ProjectSettings')):
            raise ValueError('Unity project layout (Assets/Packages/ProjectSettings) not found; push project files via gpu_transfer or pass project_subdir.')
        return repo_root, uroot, rel

    def _session_for(self, uroot):
        with self._lock:
            if uroot not in self.sessions:
                sdir = self.config_store.data_dir / 'unity' / hashlib.sha256(str(uroot).encode()).hexdigest()[:16]
                self.sessions[uroot] = _UnitySession(self, sdir)
            return self.sessions[uroot]

    def _find_existing_session(self, repo_root, project_id, project_subdir=None):
        with self._lock:
            if project_subdir is not None:
                norm = _normalize_subdir(project_subdir)
                cand = safe_inside(repo_root, norm) if norm else repo_root
                return self.sessions.get(cand)
            key = (repo_root, project_id)
            if key in self.active_subdirs:
                rel = self.active_subdirs[key]
                cand = safe_inside(repo_root, rel) if rel else repo_root
                if cand in self.sessions:
                    return self.sessions[cand]
            for uroot, sess in self.sessions.items():
                if uroot == repo_root or repo_root in uroot.parents:
                    return sess
            return None

    def session_action(self, project_id, action, *, project_subdir=None, discard_changes=False, peer=None):
        ws, repo_root = self.workspaces.resolve(project_id, peer=peer)
        if action == 'state':
            sess = self._find_existing_session(repo_root, project_id, project_subdir)
            return sess.state() if sess else {'running': False, 'ready': False, 'state': 'not_running'}
        if action == 'stop':
            sess = self._find_existing_session(repo_root, project_id, project_subdir)
            if not sess:
                self.active_subdirs.pop((repo_root, project_id), None)
                return {'stopped': True}
            with self.scheduler.operation(repo_root, busy_timeout=30):
                self.active_subdirs.pop((repo_root, project_id), None)
                return sess.stop()
        if ws.get('read_only'):
            raise ValueError('Workspace is read-only; Unity Editor requires a writable workspace.')
        repo_root, uroot, rel = self._resolve_unity_root(project_id, project_subdir, peer=peer)
        sess = self._session_for(uroot)
        if action == 'recover':
            if discard_changes is not True:
                raise ValueError('Set discard_changes=true to restart Unity and discard unsaved edits.')
            with self.scheduler.operation(repo_root, ('unity', repo_root, project_id), engine='unity', busy_timeout=15):
                sess.stop()
                res = sess.start(project_id, uroot, rel)
                if sess.editor is not None:
                    self.scheduler.track(('unity', repo_root, project_id), sess.editor)
                return {**res, 'restarted': True}
        if action == 'start':
            with self.scheduler.operation(repo_root, ('unity', repo_root, project_id), engine='unity', busy_timeout=45):
                res = sess.start(project_id, uroot, rel)
                self.active_subdirs[(repo_root, project_id)] = rel
                if sess.editor is not None:
                    self.scheduler.track(('unity', repo_root, project_id), sess.editor)
                return res
        raise ValueError('action must be "start", "state", "recover", or "stop".')

    def list_tools(self, project_id, *, query=None, name=None, full=False, refresh=False, peer=None):
        _, uroot, _ = self._resolve_unity_root(project_id, peer=peer)
        entries, ready, diag = self._session_for(uroot).get_tools(refresh=bool(refresh))
        extra = {'ready': ready, 'total': len(entries)}
        if diag:
            extra['diagnostic'] = diag
        if name:
            return {'tools': [e for e in entries if e['name'] == name], **extra}
        if full:
            return {'tools': entries, **extra}
        terms = (query or '').strip().casefold().split()
        if terms:
            matches = [
                {'name': e['name'], 'description': (e.get('description') or '')[:160]}
                for e in entries
                if all(t in (e['name'] + ' ' + e.get('description', '')).casefold() for t in terms)
            ]
        else:
            matches = [e['name'] for e in entries]
        return {'tools': matches, **extra}

    def call_tool(self, project_id, name, arguments=None, *, peer=None):
        ws, _ = self.workspaces.resolve(project_id, peer=peer)
        if ws.get('read_only'):
            raise ValueError('Workspace is read-only; Unity tool calls are disabled.')
        _, uroot, _ = self._resolve_unity_root(project_id, peer=peer)
        return self._session_for(uroot).call_tool(name, arguments, peer_id=ws['peer_id'])

    def reap(self):
        with self._lock:
            items = list(self.sessions.values())
        for sess in items:
            if sess.lock.acquire(blocking=False):
                try:
                    if sess.editor is not None and sess.editor.poll() is not None:
                        sess._close_rpc()
                        sess.editor.close()
                        sess.editor = None
                finally:
                    sess.lock.release()

    def stop_all(self):
        with self._lock:
            items = list(self.sessions.values())
        for sess in items:
            try:
                sess.stop()
            except Exception:
                pass
