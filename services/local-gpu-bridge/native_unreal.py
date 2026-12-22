"""Project-pinned Unreal Engine 5.8 Editor + official ModelContextProtocol HTTP adapter."""
import hashlib
import json
import logging
import os
import pathlib
import re
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid

from native_control import clean_relative, inside, private_result, private_text
from remote_privacy import remote_json


def _normalize_relative(value, field_name):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f'{field_name} must be a project-relative path.')
    cleaned = value.strip().rstrip('/')
    if cleaned in ('', '.'):
        return ''
    return clean_relative(cleaned)

# Block host-escape, outbound-client, credential, and desktop-capture tool names.
DENIED = re.compile(
    r'(?:^|[._ /-])(?:shell|bash|powershell|cmd|mcp[_-]?client|network|http[_-]?request|'
    r'download|auth|account|credential|license|desktop|telemetry)(?:$|[._ /-])',
    re.I,
)
PORT_MIN = 18900
PORT_MAX = 18999


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _parse_mcp_response(raw, content_type=''):
    """Decode either direct application/json or Streamable HTTP text/event-stream."""
    text = raw.decode('utf-8', errors='replace').strip()
    if not text:
        return {}
    if 'text/event-stream' in (content_type or '').lower() or text.startswith('data:') or text.startswith('event:'):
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
            raise ValueError('Unreal MCP returned an empty event stream.')
        return last_payload
    return json.loads(text)


class UnrealControl:
    def __init__(self, native, session_dir=None):
        self.native = native
        self.session_dir = session_dir
        self.editor = None
        self.editor_project = None
        self.editor_subdir = None
        self.editor_uproject = None
        self.editor_log = None
        self.port = None
        self.session_id = None
        self.protocol_version = '2025-06-18'
        self.next_id = 0
        self.mcp_ready = False
        self.lock = threading.RLock()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def settings(self):
        return self.native.config.get('native', {})

    def environment(self):
        settings = self.settings()
        data = pathlib.Path(settings.get('unreal_data_dir') or (self.native.root / 'unreal'))
        env = {
            k: v for k, v in os.environ.items()
            if not any(s in k.upper() for s in ('TOKEN', 'SECRET', 'PASSWORD', 'CREDENTIAL', 'API_KEY', 'CLAUDE_', 'ORCA_', 'PROXY'))
        }
        temp_dir = (self.session_dir or data) / 'temp'
        temp_dir.mkdir(parents=True, exist_ok=True)
        env['TEMP'] = str(temp_dir)
        env['TMP'] = str(temp_dir)
        env['TZ'] = 'UTC'
        env['UE_TELEMETRY_DISABLE'] = '1'
        return env

    def resolve_uproject(self, project_id, project_subdir=None, uproject=None, *, require_exists=True):
        project, root = self.native.project(project_id)
        norm_uproj = _normalize_relative(uproject, 'uproject')
        norm_sub = _normalize_relative(project_subdir, 'project_subdir')

        if norm_uproj is not None and norm_sub is not None:
            raise ValueError('Provide either project_subdir or uproject, not both.')
        if norm_uproj is not None:
            if not norm_uproj:
                raise ValueError('uproject must be a project-relative .uproject path.')
            target = inside(root, norm_uproj)
            if target.suffix.lower() != '.uproject' or (require_exists and not target.is_file()):
                raise ValueError('Select an existing project-relative .uproject file.')
            rel_sub = '' if target.parent == root else target.parent.relative_to(root).as_posix()
            return project, target.parent, target, rel_sub

        if norm_sub is not None and norm_sub.lower().endswith('.uproject'):
            target = inside(root, norm_sub)
            if require_exists and not target.is_file():
                raise ValueError('Select an existing project-relative .uproject file.')
            rel_sub = '' if target.parent == root else target.parent.relative_to(root).as_posix()
            return project, target.parent, target, rel_sub

        subdir = norm_sub if norm_sub is not None else project.get('unreal_subdir', '')
        search_root = inside(root, subdir) if subdir else root
        if not require_exists:
            return project, search_root, None, subdir
        if not search_root.is_dir():
            raise ValueError('The requested Unreal project_subdir does not exist.')
        candidates = sorted(p for p in search_root.glob('*.uproject') if p.is_file() and not p.is_symlink())
        if len(candidates) == 1:
            return project, candidates[0].parent, candidates[0], subdir
        if len(candidates) > 1:
            raise ValueError('Multiple .uproject files found. Configure unreal_subdir locally or pass uproject.')
        raise ValueError('No .uproject file found in this approved project. Configure unreal_subdir or pass project_subdir / uproject.')

    def status(self):
        settings = self.settings()
        exe = settings.get('unreal_executable', '')
        installed = bool(exe) and pathlib.Path(exe).is_file()
        running = bool(self.editor and self.editor.poll() is None)
        return {
            'engine': 'unreal',
            'installed': installed,
            'network_isolated': bool(installed and self.native.guard.ready('unreal')),
            'running': running,
            'connected': bool(running and self.mcp_ready),
        }

    def _http_post(self, payload, *, include_session=True, timeout=60):
        if not self.port:
            raise ValueError('Unreal MCP server port is not assigned.')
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
                raise ValueError('Unreal MCP response exceeds transfer limit.')
            sess = resp.headers.get('Mcp-Session-Id')
            ctype = resp.headers.get('Content-Type', '')
            status_code = resp.status
        if status_code == 202 or not raw.strip():
            return {}, sess
        return _parse_mcp_response(raw, ctype), sess

    def _initialize_session(self, timeout=10):
        self.next_id += 1
        body = {
            'jsonrpc': '2.0',
            'id': self.next_id,
            'method': 'initialize',
            'params': {
                'protocolVersion': '2025-06-18',
                'capabilities': {},
                'clientInfo': {'name': 'mcp-harbor', 'version': '1.0'},
            },
        }
        reply, sess = self._http_post(body, include_session=False, timeout=timeout)
        if 'error' in reply:
            raise ValueError('Unreal MCP initialize failed.')
        result = reply.get('result') or {}
        if sess:
            self.session_id = sess
        if isinstance(result.get('protocolVersion'), str) and result['protocolVersion']:
            self.protocol_version = result['protocolVersion']
        # Send notifications/initialized per MCP Streamable HTTP spec.
        self._http_post({'jsonrpc': '2.0', 'method': 'notifications/initialized', 'params': {}}, include_session=True, timeout=timeout)
        self.mcp_ready = True

    def _rpc(self, method, params=None, *, timeout=120):
        if not self.editor or self.editor.poll() is not None:
            self.mcp_ready = False
            raise ValueError('Start this approved project with unreal_start first. Unmanaged editors are not controlled.')
        if not self.session_id:
            self._initialize_session(timeout=min(timeout, 15))
        for attempt in range(2):
            self.next_id += 1
            body = {'jsonrpc': '2.0', 'id': self.next_id, 'method': method, 'params': params or {}}
            try:
                reply, _ = self._http_post(body, include_session=True, timeout=timeout)
            except urllib.error.HTTPError as err:
                err.close()
                if err.code in (400, 404) and attempt == 0:
                    # Stale session id after restart or timeout -> reinitialize once.
                    self.session_id = None
                    self._initialize_session(timeout=min(timeout, 15))
                    continue
                raise ValueError(f'Unreal MCP HTTP error ({err.code}). Inspect editor state and arguments.') from None
            except OSError:
                self.mcp_ready = False
                raise ValueError('Unreal MCP server is not reachable yet. Poll unreal_state while the editor finishes loading.') from None
            if 'error' in reply:
                msg = reply['error'].get('message', 'Unreal rejected the request.') if isinstance(reply['error'], dict) else 'Unreal rejected the request.'
                raise ValueError(private_text(str(msg)[:600]))
            self.mcp_ready = True
            return reply.get('result', {})
        raise ValueError('Unreal MCP session could not be established.')

    def running_start(self, project_id, project_subdir=None, uproject=None):
        if self.editor is None or self.editor.poll() is not None:
            return None
        if self.editor_project != project_id:
            raise ValueError('Stop the managed Unreal Editor before switching projects.')
        if project_subdir is not None or uproject is not None:
            _, _, req_uproj, req_sub = self.resolve_uproject(project_id, project_subdir=project_subdir, uproject=uproject, require_exists=False)
            if req_sub != (self.editor_subdir or '') or (req_uproj is not None and self.editor_uproject and req_uproj.resolve() != self.editor_uproject.resolve()):
                raise ValueError('Stop the managed Unreal Editor before switching project_subdir.')
        return {'started': True, 'project_id': project_id, 'project_subdir': self.editor_subdir or '', 'already_running': True}

    def start(self, project_id, project_subdir=None, uproject=None, render_offscreen=False, port=None):
        if type(render_offscreen) is not bool:
            raise ValueError('render_offscreen must be boolean.')
        with self.lock:
            project, _, _, _ = self.resolve_uproject(project_id, project_subdir=project_subdir, uproject=uproject, require_exists=False)
            self.native.guard.require('unreal')
            running = self.running_start(project_id, project_subdir=project_subdir, uproject=uproject)
            if running:
                return running
            if self.editor:
                self.editor.close()
                self.editor = None
            self.session_id = None
            self.mcp_ready = False

            if project.get('git', {}).get('enabled') and project['git'].get('auto_pull_before_render'):
                from native_git import git_for
                _, repository = self.native.project(project_id)
                git_for(self.native, project, repository).pull(uuid.uuid4().hex)

            project, proj_dir, uproj_file, rel_sub = self.resolve_uproject(project_id, project_subdir=project_subdir, uproject=uproject, require_exists=True)

            exe = self.settings().get('unreal_executable', '')
            if not exe or not pathlib.Path(exe).is_file():
                raise ValueError('Unreal Engine executable is not configured locally.')
            if port is None:
                raise ValueError('Internal error: missing allocated MCP port.')
            self.port = port

            folder = self.session_dir or pathlib.Path(self.settings().get('unreal_data_dir') or (self.native.root / 'unreal'))
            folder.mkdir(parents=True, exist_ok=True)
            log = folder / 'editor.log'
            if log.is_file():
                try:
                    log.replace(log.with_name('editor.previous.log'))
                except OSError:
                    pass
            self.editor_log = log

            args = [
                exe,
                str(uproj_file),
                '-EnablePlugins=ModelContextProtocol,AllToolsets,PythonScriptPlugin',
                '-DisablePlugins=MCPClientToolset',
                '-ModelContextProtocolStartServer',
                f'-ModelContextProtocolPort={self.port}',
                '-ini:Engine:[HTTPServer.Listeners]:DefaultBindAddress=127.0.0.1',
                '-unattended',
                '-nosound',
                '-nop4',
                '-nosplash',
                '-NoLiveCoding',
                '-NoZenServer',
                '-DDC=InstalledNoZenLocalFallback',
                '-NoCrashDialog',
                '-notraceserver',
                '-NoLoadStartupPackages',
                '-NoRestoreOpenAssetTabs',
                f'-abslog={log}',
            ]
            if render_offscreen:
                args.append('-RenderOffscreen')

            # Unreal Editor spawns ShaderCompileWorker / asset workers; kill the entire Job tree on stop().
            self.editor = self.native.process_factory(
                args, proj_dir, log, self.environment(),
                show_window=not render_offscreen, process_limit=128,
            )
            self.editor_project = project_id
            self.editor_subdir = rel_sub
            self.editor_uproject = uproj_file
            _, repo_root = self.native.project(project_id)
            return {
                'started': True,
                'project_id': project_id,
                'project_subdir': rel_sub,
                'uproject': uproj_file.relative_to(repo_root).as_posix(),
                'ready': False,
                'render_offscreen': render_offscreen,
                'next': 'Poll unreal_state until ready=true, then call unreal_tools.',
            }

    def editor_state(self, project_id):
        self.native.project(project_id)
        editor = self.editor
        if not editor or editor.poll() is not None or self.editor_project != project_id:
            self.mcp_ready = False
            return {'running': False, 'ready': False, 'state': 'not_running'}
        if not self.lock.acquire(blocking=False):
            return {'running': True, 'ready': self.mcp_ready, 'state': 'busy'}
        try:
            try:
                if not self.session_id:
                    self._initialize_session(timeout=3)
                else:
                    self._rpc('ping', {}, timeout=3)
                return {'running': True, 'ready': True, 'state': 'ready'}
            except (OSError, ValueError):
                return {
                    'running': True,
                    'ready': False,
                    'state': 'starting',
                    'next': 'Unreal Editor is still loading shaders/plugins. Poll unreal_state again.',
                }
        finally:
            self.lock.release()

    def stop(self, project_id):
        with self.lock:
            self.native.project(project_id)
            if self.editor_project not in (None, project_id):
                raise ValueError('This is not the managed Unreal project.')
            if self.editor:
                self.editor.stop()
                self.editor.close()
            self.editor = None
            self.editor_project = None
            self.editor_subdir = None
            self.editor_uproject = None
            self.session_id = None
            self.mcp_ready = False
            return {'stopped': True}

    def tools(self, project_id):
        with self.lock:
            self.native.project(project_id)
            if not self.editor or self.editor.poll() is not None or self.editor_project != project_id:
                raise ValueError('Start this approved project with unreal_start first. Unmanaged editors are not controlled.')
            self.native.guard.require('unreal')
            catalog = self._rpc('tools/list', {}, timeout=30).get('tools', [])
            exposed = []
            for entry in catalog:
                name = entry.get('name', '')
                if not isinstance(name, str) or not name or DENIED.search(name):
                    continue
                exposed.append(private_result(remote_json({
                    k: entry[k] for k in ('name', 'description', 'inputSchema') if k in entry
                })))
            exposed.sort(key=lambda t: t.get('name', ''))
            return {'tools': exposed, 'ready': True}

    def call(self, project_id, name, arguments=None):
        if not isinstance(name, str) or not name or DENIED.search(name):
            raise ValueError('This Unreal tool is not exposed.')
        arguments = {} if arguments is None else arguments
        if not isinstance(arguments, dict) or len(json.dumps(arguments, ensure_ascii=False)) > 65536:
            raise ValueError('Unreal arguments must be an object under 64 KB.')
        with self.lock:
            self.native.project(project_id)
            if not self.editor or self.editor.poll() is not None or self.editor_project != project_id:
                raise ValueError('Start this approved project with unreal_start first. Unmanaged editors are not controlled.')
            self.native.guard.require('unreal')
            exposed = {t['name'] for t in self.tools(project_id)['tools']}
            if name not in exposed:
                raise ValueError('Read unreal_tools and use an exposed tool name.')
            result = self._rpc('tools/call', {'name': name, 'arguments': arguments}, timeout=180)
            return private_result(remote_json(result))


class UnrealProjects:
    def __init__(self, native):
        self.native = native
        self.base = UnrealControl(native)
        self.sessions = {}

    def _allocate_port(self):
        used = {s.port for s in self.sessions.values() if s.port and s.editor and s.editor.poll() is None}
        for port in range(PORT_MIN, PORT_MAX + 1):
            if port in used:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.2)
                if probe.connect_ex(('127.0.0.1', port)) != 0:
                    return port
        raise ValueError('No free local Unreal MCP port is available.')

    def session(self, ident):
        _, root = self.native.project(ident)
        with self.native.lock:
            if root not in self.sessions:
                data = pathlib.Path(self.base.settings().get('unreal_data_dir') or (self.native.root / 'unreal'))
                directory = data / 'projects' / hashlib.sha256(str(root).encode()).hexdigest()
                self.sessions[root] = UnrealControl(self.native, directory)
            return self.sessions[root]

    def status(self):
        result = self.base.status()
        with self.native.lock:
            editors = [s for s in self.sessions.values() if (editor := s.editor) and editor.poll() is None]
            result.update(
                running=bool(editors),
                connected=any(s.mcp_ready for s in editors),
            )
        return result

    def running(self, root):
        with self.native.lock:
            session = self.sessions.get(root)
            return bool(session and session.editor and session.editor.poll() is None)

    def reap(self):
        with self.native.lock:
            sessions = tuple(self.sessions.values())
        for session in sessions:
            if not session.lock.acquire(blocking=False):
                continue
            try:
                editor = session.editor
                if editor is not None and editor.poll() is not None:
                    session.editor = None
                    session.editor_project = None
                    session.editor_subdir = None
                    session.editor_uproject = None
                    session.session_id = None
                    session.mcp_ready = False
                    editor.close()
            finally:
                session.lock.release()

    def state(self, project_id):
        return self.session(project_id).editor_state(project_id)

    def start(self, project_id, project_subdir=None, uproject=None, render_offscreen=False):
        session = self.session(project_id)
        if session.lock.acquire(blocking=False):
            try:
                running = session.running_start(project_id, project_subdir=project_subdir, uproject=uproject)
                if running:
                    self.native.guard.require('unreal')
                    return running
            finally:
                session.lock.release()
        with self.native.operation(project_id, 'unreal', busy_timeout=45) as (_, root):
            session = self.session(project_id)
            with self.native.lock:
                port = session.port if (session.editor and session.editor.poll() is None) else self._allocate_port()
            try:
                return session.start(project_id, project_subdir=project_subdir, uproject=uproject, render_offscreen=render_offscreen, port=port)
            finally:
                if session.editor_project == project_id and session.editor is not None:
                    self.native.capacity.track(('unreal', root, project_id), session.editor)

    def stop(self, project_id):
        with self.native.operation(project_id, None, busy_timeout=30):
            return self.session(project_id).stop(project_id)

    def tools(self, project_id, query=None, name=None, full=False):
        catalog = self.session(project_id).tools(project_id)
        if full or (not query and name is None):
            if full:
                return catalog
            if query is None and name is None:
                return catalog
        entries = catalog['tools']
        if name is not None:
            matches = [e for e in entries if e.get('name') == name]
            return {**catalog, 'tools': matches}
        terms = (query or '').strip().casefold().split()
        if not terms:
            return catalog
        matches = [
            e['name'] for e in entries
            if all(t in (' '.join(str(e.get(k, '')) for k in ('name', 'description'))).casefold() for t in terms)
        ]
        return {**catalog, 'tools': matches}

    def call(self, project_id, name, arguments=None):
        with self.native.operation(project_id, None, busy_timeout=180):
            return self.session(project_id).call(project_id, name, arguments)
