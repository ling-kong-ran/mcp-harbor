"""Unreal Engine 5.8 Editor + official Streamable HTTP MCP adapter with cached tool catalog."""
import hashlib
import json
import os
import pathlib
import re
import socket
import threading
import urllib.error
import urllib.request

from gpu_mcp.privacy import redact_json, redact_text
from gpu_mcp.process import ManagedProcess
from gpu_mcp.workspace import clean_relative, find_engine_subdir, safe_inside

PORT_MIN = 18900
PORT_MAX = 18999

# Block host-escape, arbitrary shell, credential, and desktop-capture tools.
DENIED_TOOLS_RE = re.compile(
    r'(?:^|[._ /-])(?:shell|bash|powershell|cmd|mcp[_-]?client|network|http[_-]?request|'
    r'download|auth|account|credential|license|desktop|telemetry)(?:$|[._ /-])',
    re.I,
)
# Additional restriction enforced whenever peer `allow_scripts` is disabled.
DENIED_NO_SCRIPTS_RE = re.compile(
    r'(?:^|[._ /-])(?:python|py|script|exec|execute|eval|console|command)(?:$|[._ /-])',
    re.I,
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _normalize_rel(value, field_name):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f'{field_name} must be a project-relative path.')
    cleaned = value.strip().rstrip('/')
    if cleaned in ('', '.'):
        return ''
    return clean_relative(cleaned)


def _parse_mcp_response(raw, content_type=''):
    text = raw.decode('utf-8', errors='replace').strip()
    if not text:
        return {}
    if 'text/event-stream' in (content_type or '').lower() or text.startswith(('data:', 'event:')):
        last_payload = None
        for line in text.splitlines():
            if line.startswith('data:'):
                chunk = line[5:].strip()
                if chunk:
                    try:
                        last_payload = json.loads(chunk)
                    except ValueError:
                        pass
        if last_payload is None:
            raise ValueError('Unreal MCP returned an empty SSE stream.')
        return last_payload
    return json.loads(text)


class _UnrealSession:
    def __init__(self, engine, session_dir):
        self.engine = engine
        self.session_dir = pathlib.Path(session_dir)
        self.editor = None
        self.project_id = None
        self.subdir = None
        self.uproject = None
        self.port = None
        self.session_id = None
        self.protocol_version = '2025-06-18'
        self.next_id = 0
        self.mcp_ready = False
        self.allow_scripts = False
        self._cached_tools = None  # list of base-filtered tool dicts; avoids per-call tools/list RPC!
        self.lock = threading.RLock()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _env(self):
        env = {
            k: v for k, v in os.environ.items()
            if not any(s in k.upper() for s in ('TOKEN', 'SECRET', 'PASSWORD', 'CREDENTIAL', 'API_KEY', 'CLAUDE_', 'ORCA_', 'PROXY'))
        }
        tmp = self.session_dir / 'temp'
        tmp.mkdir(parents=True, exist_ok=True)
        env['TEMP'] = str(tmp)
        env['TMP'] = str(tmp)
        env['TZ'] = 'UTC'
        env['UE_TELEMETRY_DISABLE'] = '1'
        return env

    def _http_post(self, payload, *, include_session=True, timeout=60):
        if not self.port:
            raise ValueError('Unreal MCP port not assigned.')
        headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
        }
        if include_session and self.session_id:
            headers['Mcp-Session-Id'] = self.session_id
            headers['Mcp-Protocol-Version'] = self.protocol_version
        req = urllib.request.Request(
            f'http://127.0.0.1:{self.port}/mcp',
            data=json.dumps(payload, ensure_ascii=False).encode('utf-8'),
            headers=headers,
            method='POST',
        )
        with self.opener.open(req, timeout=timeout) as resp:
            raw = resp.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise ValueError('Unreal MCP response exceeds 16 MB limit.')
            sess = resp.headers.get('Mcp-Session-Id')
            ctype = resp.headers.get('Content-Type', '')
            code = resp.status
        if code == 202 or not raw.strip():
            return {}, sess
        return _parse_mcp_response(raw, ctype), sess

    def _init_session(self, timeout=10):
        self.next_id += 1
        reply, sess = self._http_post({
            'jsonrpc': '2.0',
            'id': self.next_id,
            'method': 'initialize',
            'params': {
                'protocolVersion': '2025-06-18',
                'capabilities': {},
                'clientInfo': {'name': 'gpu-mcp-v2', 'version': '2.0'},
            },
        }, include_session=False, timeout=timeout)
        if 'error' in reply:
            raise ValueError('Unreal MCP initialize failed.')
        res = reply.get('result') or {}
        if sess:
            self.session_id = sess
        if isinstance(res.get('protocolVersion'), str) and res['protocolVersion']:
            self.protocol_version = res['protocolVersion']
        self._http_post({'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}}, include_session=True, timeout=timeout)
        self.mcp_ready = True

    def _rpc(self, method, params=None, *, timeout=120):
        if not self.editor or self.editor.poll() is not None:
            self.mcp_ready = False
            self._cached_tools = None
            raise ValueError('Unreal Editor is not running for this project; call unreal_session(action="start") first.')
        if not self.session_id:
            self._init_session(timeout=min(timeout, 15))
        for attempt in range(2):
            self.next_id += 1
            body = {'jsonrpc': '2.0', 'id': self.next_id, 'method': method, 'params': params or {}}
            try:
                reply, _ = self._http_post(body, include_session=True, timeout=timeout)
            except urllib.error.HTTPError as err:
                err.close()
                if err.code in (400, 404) and attempt == 0:
                    self.session_id = None
                    self._cached_tools = None
                    self._init_session(timeout=min(timeout, 15))
                    continue
                raise ValueError(f'Unreal MCP HTTP error {err.code}.') from None
            except OSError:
                self.mcp_ready = False
                raise ValueError('Unreal MCP server is still starting; poll unreal_session(action="state").') from None
            if 'error' in reply:
                msg = reply['error'].get('message', 'Unreal rejected request.') if isinstance(reply['error'], dict) else 'Unreal rejected request.'
                raise ValueError(redact_text(str(msg)[:800]))
            self.mcp_ready = True
            return reply.get('result', {})
        raise ValueError('Could not establish Unreal MCP session.')

    def resolve_uproject(self, project, root, project_subdir=None, uproject=None):
        norm_up = _normalize_rel(uproject, 'uproject')
        norm_sub = _normalize_rel(project_subdir, 'project_subdir')
        if norm_up is not None and norm_sub is not None:
            raise ValueError('Provide either project_subdir or uproject, not both.')
        if norm_up:
            target = safe_inside(root, norm_up)
            if target.suffix.lower() != '.uproject' or not target.is_file():
                raise ValueError('Specified .uproject file was not found.')
            rel_sub = '' if target.parent == root else target.parent.relative_to(root).as_posix()
            return target.parent, target, rel_sub
        search_root, rel_sub = find_engine_subdir(root, 'unreal', norm_sub)
        if not search_root.is_dir():
            raise ValueError('Unreal project_subdir does not exist.')
        candidates = sorted(p for p in search_root.glob('*.uproject') if p.is_file() and not p.is_symlink())
        if len(candidates) == 1:
            return candidates[0].parent, candidates[0], rel_sub
        if len(candidates) > 1:
            raise ValueError('Multiple .uproject files found; pass uproject explicitly.')
        raise ValueError('No .uproject file found in workspace; push project files via gpu_transfer first.')

    def start(self, project, root, port, *, project_subdir=None, uproject=None, render_offscreen=False):
        with self.lock:
            self.engine.guard.require('unreal')
            if self.editor and self.editor.poll() is None:
                return {
                    'started': True,
                    'already_running': True,
                    'project_id': project['id'],
                    'project_subdir': self.subdir or '',
                    'ready': self.mcp_ready,
                }
            if self.editor:
                self.editor.close()
                self.editor = None
            self.session_id = None
            self.mcp_ready = False
            self._cached_tools = None

            proj_dir, uproj_file, rel_sub = self.resolve_uproject(project, root, project_subdir, uproject)
            exe = self.engine.executable()
            if not exe or not pathlib.Path(exe).is_file():
                raise ValueError('unreal_executable is not configured locally.')
            self.port = port
            self.session_dir.mkdir(parents=True, exist_ok=True)
            log = self.session_dir / 'editor.log'
            if log.is_file():
                try:
                    log.replace(log.with_name('editor.previous.log'))
                except OSError:
                    pass

            allow_scripts = bool(project.get('allow_scripts', False))
            self.allow_scripts = allow_scripts
            plugins = (
                'ModelContextProtocol,AllToolsets,PythonScriptPlugin'
                if allow_scripts else 'ModelContextProtocol,AllToolsets'
            )
            disable_plugins = (
                'MCPClientToolset'
                if allow_scripts else 'MCPClientToolset,PythonScriptPlugin'
            )
            args = [
                exe,
                str(uproj_file),
                f'-EnablePlugins={plugins}',
                f'-DisablePlugins={disable_plugins}',
                '-ModelContextProtocolStartServer',
                f'-ModelContextProtocolPort={self.port}',
                '-ini:Engine:[HTTPServer.Listeners]:DefaultBindAddress=127.0.0.1',
                '-unattended', '-nosound', '-nop4', '-nosplash',
                '-NoLiveCoding', '-NoZenServer', '-DDC=InstalledNoZenLocalFallback',
                '-NoCrashDialog', '-notraceserver', '-NoLoadStartupPackages',
                '-NoRestoreOpenAssetTabs', f'-abslog={log}',
            ]
            if render_offscreen:
                args.append('-RenderOffscreen')

            self.editor = self.engine.process_factory(
                args, proj_dir, log, self._env(),
                show_window=not render_offscreen, process_limit=128,
            )
            self.project_id = project['id']
            self.subdir = rel_sub
            self.uproject = uproj_file
            return {
                'started': True,
                'project_id': project['id'],
                'project_subdir': rel_sub,
                'uproject': uproj_file.relative_to(root).as_posix(),
                'ready': False,
                'render_offscreen': render_offscreen,
                'next': 'Poll unreal_session(action="state") until ready=true, then call unreal_tools.',
            }

    def state(self):
        if not self.editor or self.editor.poll() is not None:
            self.mcp_ready = False
            self._cached_tools = None
            return {'running': False, 'ready': False, 'state': 'not_running'}
        if not self.lock.acquire(blocking=False):
            return {'running': True, 'ready': self.mcp_ready, 'state': 'busy'}
        try:
            try:
                if not self.session_id:
                    self._init_session(timeout=3)
                else:
                    self._rpc('ping', {}, timeout=3)
                return {'running': True, 'ready': True, 'state': 'ready'}
            except (OSError, ValueError):
                return {'running': True, 'ready': False, 'state': 'starting'}
        finally:
            self.lock.release()

    def stop(self):
        with self.lock:
            if self.editor:
                self.editor.stop()
                self.editor.close()
            self.editor = None
            self.project_id = None
            self.subdir = None
            self.uproject = None
            self.session_id = None
            self.mcp_ready = False
            self.allow_scripts = False
            self._cached_tools = None
            return {'stopped': True}

    def _is_tool_denied(self, name, allow_scripts=None):
        if not isinstance(name, str) or not name:
            return True
        norm = re.sub(r'([a-z0-9])([A-Z])', r'\1_\2', name)
        if DENIED_TOOLS_RE.search(name) or DENIED_TOOLS_RE.search(norm):
            return True
        eff = self.allow_scripts if allow_scripts is None else (self.allow_scripts and bool(allow_scripts))
        if not eff and (DENIED_NO_SCRIPTS_RE.search(name) or DENIED_NO_SCRIPTS_RE.search(norm)):
            return True
        return False

    def get_tools(self, *, refresh=False, allow_scripts=None):
        with self.lock:
            self.engine.guard.require('unreal')
            if self._cached_tools is None or refresh:
                catalog = self._rpc('tools/list', {}, timeout=30).get('tools', [])
                exposed = []
                for entry in catalog:
                    name = entry.get('name', '')
                    if not isinstance(name, str) or not name or DENIED_TOOLS_RE.search(name):
                        continue
                    exposed.append(redact_json({k: entry[k] for k in ('name', 'description', 'inputSchema') if k in entry}))
                exposed.sort(key=lambda t: t.get('name', ''))
                self._cached_tools = exposed
            return [t for t in self._cached_tools if not self._is_tool_denied(t.get('name', ''), allow_scripts=allow_scripts)]

    def call_tool(self, name, arguments=None, *, allow_scripts=None):
        if self._is_tool_denied(name, allow_scripts=allow_scripts):
            raise ValueError('This Unreal tool is not exposed (or requires allow_scripts=true).')
        arguments = arguments or {}
        if not isinstance(arguments, dict) or len(json.dumps(arguments, ensure_ascii=False)) > 65536:
            raise ValueError('arguments must be a JSON object under 64 KB.')
        with self.lock:
            self.engine.guard.require('unreal')
            exposed_names = {t['name'] for t in self.get_tools(refresh=False, allow_scripts=allow_scripts)}
            if name not in exposed_names:
                # Refresh once in case a plugin registered tools after initial load.
                exposed_names = {t['name'] for t in self.get_tools(refresh=True, allow_scripts=allow_scripts)}
                if name not in exposed_names:
                    raise ValueError(f'Unknown Unreal tool "{name}". Call unreal_tools first.')
            res = self._rpc('tools/call', {'name': name, 'arguments': arguments}, timeout=180)
            return redact_json(res)


class UnrealEngine:
    """Multi-project coordinator for managed Unreal Engine 5.8 Editor instances."""

    def __init__(self, config_store, workspaces, scheduler, guard, process_factory=ManagedProcess):
        self.config_store = config_store
        self.workspaces = workspaces
        self.scheduler = scheduler
        self.guard = guard
        self.process_factory = process_factory
        self._lock = threading.RLock()
        self.sessions = {}  # resolved_root -> _UnrealSession

    def executable(self):
        with self.config_store.lock:
            return self.config_store.data.get('engines', {}).get('unreal_executable', '')

    def status(self):
        exe = self.executable()
        installed = bool(exe) and pathlib.Path(exe).is_file()
        with self._lock:
            active = [s for s in self.sessions.values() if s.editor and s.editor.poll() is None]
        return {
            'engine': 'unreal',
            'installed': installed,
            'network_isolated': bool(installed and self.guard.ready('unreal')),
            'running': len(active),
            'connected': any(s.mcp_ready for s in active),
        }

    def _allocate_port(self):
        with self._lock:
            used = {s.port for s in self.sessions.values() if s.port and s.editor and s.editor.poll() is None}
        for port in range(PORT_MIN, PORT_MAX + 1):
            if port in used:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.2)
                if probe.connect_ex(('127.0.0.1', port)) != 0:
                    return port
        raise ValueError('No free local Unreal MCP port available (18900-18999).')

    def _session_for(self, root):
        with self._lock:
            if root not in self.sessions:
                sdir = self.config_store.data_dir / 'unreal' / hashlib.sha256(str(root).encode()).hexdigest()[:16]
                self.sessions[root] = _UnrealSession(self, sdir)
            return self.sessions[root]

    def session_action(self, project_id, action, *, project_subdir=None, uproject=None,
                       render_offscreen=False, peer=None):
        project, root = self.workspaces.resolve(project_id, peer=peer)
        sess = self._session_for(root)
        if action == 'state':
            return sess.state()
        if action == 'stop':
            with self.scheduler.operation(root, busy_timeout=30):
                return sess.stop()
        if action == 'start':
            if project.get('read_only'):
                raise ValueError('Workspace is read-only; Unreal Editor requires a writable workspace.')
            with self.scheduler.operation(root, ('unreal', root, project_id), engine='unreal', busy_timeout=45):
                port = sess.port if (sess.editor and sess.editor.poll() is None) else self._allocate_port()
                res = sess.start(
                    project, root, port,
                    project_subdir=project_subdir, uproject=uproject,
                    render_offscreen=bool(render_offscreen),
                )
                if sess.editor is not None:
                    self.scheduler.track(('unreal', root, project_id), sess.editor)
                return res
        raise ValueError('action must be "start", "state", or "stop".')

    def list_tools(self, project_id, *, query=None, name=None, full=False, refresh=False, peer=None):
        project, root = self.workspaces.resolve(project_id, peer=peer)
        allow_scripts = bool(project.get('allow_scripts', False))
        entries = self._session_for(root).get_tools(refresh=bool(refresh), allow_scripts=allow_scripts)
        if name:
            matches = [e for e in entries if e.get('name') == name]
            return {'tools': matches, 'total': len(entries)}
        if full:
            return {'tools': entries, 'total': len(entries)}
        terms = (query or '').strip().casefold().split()
        if terms:
            matches = [
                {'name': e['name'], 'description': (e.get('description') or '')[:160]}
                for e in entries
                if all(t in (e.get('name', '') + ' ' + e.get('description', '')).casefold() for t in terms)
            ]
        else:
            matches = [e['name'] for e in entries]
        return {'tools': matches, 'total': len(entries)}

    def call_tool(self, project_id, name, arguments=None, *, peer=None):
        project, root = self.workspaces.resolve(project_id, peer=peer)
        if project.get('read_only'):
            raise ValueError('Workspace is read-only; Unreal tool calls are disabled.')
        allow_scripts = bool(project.get('allow_scripts', False))
        return self._session_for(root).call_tool(name, arguments, allow_scripts=allow_scripts)

    def reap(self):
        with self._lock:
            items = list(self.sessions.values())
        for sess in items:
            if sess.lock.acquire(blocking=False):
                try:
                    if sess.editor is not None and sess.editor.poll() is not None:
                        sess.editor.close()
                        sess.editor = None
                        sess.session_id = None
                        sess.mcp_ready = False
                        sess._cached_tools = None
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
