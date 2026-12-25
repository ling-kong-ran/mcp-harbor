"""Managed VRoid Studio adapter with VRM export, license patching, and stripped PNG previews."""
import hashlib
import json
import pathlib
import socket
import threading
import time
import urllib.request
import uuid

from gpu_mcp.config import atomic_write_json
from gpu_mcp.engines.vrm import PRESETS as VRM_PRESETS, set_vrm_license
from gpu_mcp.privacy import redact_json, redact_text, strip_png_base64
from gpu_mcp.process import ManagedProcess
from gpu_mcp.workspace import safe_inside

VROID_FIELDS = {
    'state': set(), 'status': set(), 'sections': set(),
    'create': {'gender'}, 'open': {'path'}, 'save': {'path', 'replace'},
    'export_vrm': {'path', 'format', 'title', 'author', 'replace', 'license_preset'},
    'set_vrm_license': {'path', 'replace', 'license_preset'},
    'categories': {'section'}, 'enter': {'section', 'category', 'view'},
    'presets': {'section', 'category'},
    'select_preset': {'section', 'category', 'index', 'params'},
    'set_param': {'section', 'category', 'path', 'label', 'name', 'key', 'index', 'value'},
    'camera': {'action', 'region', 'angle', 'x', 'y', 'value'},
    'screenshot': {'mode'},
    'preset_preview_list': {'section', 'category', 'indexes', 'mode'},
    'preset_preview_range': {'section', 'category', 'start', 'count', 'mode'},
    'main_menu': {'discard_changes'}, 'help': {'topic'},
}


def _annotate_state(result, operation):
    if operation not in ('state', 'status') or result.get('isError'):
        return result
    for item in result.get('content', []):
        if item.get('type') != 'text':
            continue
        try:
            val = json.loads(item.get('text', ''))
        except (TypeError, ValueError):
            continue
        if not isinstance(val, dict):
            continue
        if operation == 'state' and type(val.get('ready')) is bool and type(val.get('in_edit')) is bool:
            val['editor_connected'] = True
            val['model_ready'] = val.pop('ready')
            if val.get('updating'):
                val['phase'] = 'updating_model'
                val['next_action'] = 'Wait for the current model update before mutating.'
            elif not val['in_edit']:
                val['phase'] = 'awaiting_model'
                val['next_action'] = 'No character open; call create(gender=female|male) or open(path).'
            elif val['model_ready']:
                val['phase'] = 'editing'
                val['next_action'] = 'Character ready for edits, camera, screenshot, save, or export_vrm.'
            else:
                val['phase'] = 'loading_model'
                val['next_action'] = 'Character is loading; check state again shortly.'
            item['text'] = json.dumps(val, ensure_ascii=False)
    return result


class _VroidSession:
    def __init__(self, engine, session_dir=None):
        self.engine = engine
        self.session_dir = pathlib.Path(session_dir) if session_dir else None
        self.port = 17891
        self.ports = ()
        self.session_id = None
        self.verified = False
        self.process = None
        self.lock = threading.Lock()
        self.start_lock = threading.Lock()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _rpc(self, method, params=None, timeout=90):
        req = urllib.request.Request(
            f'http://127.0.0.1:{self.port}/mcp/',
            data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or {}}).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'Accept': 'application/json'},
        )
        with self.opener.open(req, timeout=timeout) as resp:
            raw = resp.read(12 * 1024 ** 2 + 1)
        if len(raw) > 12 * 1024 ** 2:
            raise ValueError('VRoid response exceeds 12 MB limit.')
        val = json.loads(raw)
        if 'error' in val:
            raise ValueError('VRoid rejected operation; check state and arguments.')
        return val['result']

    def _ensure_started(self):
        self.engine.guard.require('vroid')
        exe = pathlib.Path(self.engine.executable())
        if not exe.is_file():
            raise ValueError('vroid_executable is not configured locally.')
        cfg_file = exe.parent / 'BepInEx/config/com.kokokoshka.vroidstudiomcp.servers.json'
        if not cfg_file.is_file():
            raise ValueError('VRoid MCP plugin configuration is missing; run scripts/install-vroid.py.')
        with self.start_lock:
            if self.process is not None and self.process.poll() is None:
                return
            self.verified = False
            folder = self.session_dir or (self.engine.config_store.data_dir / 'vroid')
            folder.mkdir(parents=True, exist_ok=True)
            prof = folder / 'profile'
            (prof / 'AppData' / 'Roaming').mkdir(parents=True, exist_ok=True)
            (prof / 'AppData' / 'Local').mkdir(parents=True, exist_ok=True)
            env = {
                'HOME': str(prof),
                'USERPROFILE': str(prof),
                'APPDATA': str(prof / 'AppData' / 'Roaming'),
                'LOCALAPPDATA': str(prof / 'AppData' / 'Local'),
            }
            if self.session_dir:
                tcp, self.port = self.engine.assign_ports(self)
                settings = json.loads(cfg_file.read_text(encoding='utf-8'))
                settings.update(tcp=f'127.0.0.1:{tcp}', mcp=f'127.0.0.1:{self.port}', dev_tools=False, debug_artifacts=False)
                atomic_write_json(folder / 'servers.json', settings)
                self.session_id = uuid.uuid4().hex
                env.update(VROID_SESSION_SETTINGS=str(folder / 'servers.json'), VROID_SESSION_ID=self.session_id)
            else:
                with socket.socket() as sock:
                    sock.settimeout(1)
                    if sock.connect_ex(('127.0.0.1', self.port)) == 0:
                        raise ValueError('VRoid MCP port 17891 is occupied by another editor.')
            if self.process is not None:
                self.process.close()
            args = [str(exe), '-screen-fullscreen', '0', '-screen-width', '1280', '-screen-height', '720', '-logFile', str(folder / 'vroid-unity.log')]
            self.process = self.engine.process_factory(args, exe.parent, folder / 'vroid.log', env, show_window=True)
            deadline = time.monotonic() + 180.0
            while time.monotonic() < deadline:
                if self.process.poll() is not None:
                    break
                try:
                    info = self._rpc('ping', timeout=2)
                    if not self.session_id or info.get('bridge_session') == self.session_id:
                        self.verified = True
                        return
                except (OSError, ValueError):
                    pass
                time.sleep(0.5)
            self.process.stop()
            self.process.close()
            self.process = None
            raise ValueError('Managed VRoid failed to start its local MCP endpoint.')

    def _validate(self, root, operation, arguments):
        if operation == 'save' and isinstance(arguments.get('path'), str) and arguments['path'].lower().endswith('.vrm'):
            operation = 'export_vrm'
        if operation not in VROID_FIELDS:
            raise ValueError(f'Unknown VRoid operation "{operation}". Call vroid_tools for allowed operations.')
        if not isinstance(arguments, dict) or set(arguments) - VROID_FIELDS[operation]:
            raise ValueError(f'Unexpected arguments for VRoid operation "{operation}".')
        args = dict(arguments)
        if operation == 'set_param':
            sels = [k for k in ('path', 'label', 'name', 'key', 'index') if k in args]
            if len(sels) != 1 or not {'section', 'category', 'value'}.issubset(args):
                raise ValueError('set_param requires section, category, value, and one selector.')
            args['index'] = str(args.pop(sels[0]))
        if operation in ('open', 'save', 'export_vrm', 'set_vrm_license'):
            fp = safe_inside(root, args.get('path'))
            suf = '.vrm' if operation in ('export_vrm', 'set_vrm_license') else '.vroid'
            if fp.suffix.lower() != suf:
                raise ValueError(f'{operation} requires a project-relative {suf} path.')
            if operation in ('open', 'set_vrm_license') and not fp.is_file():
                raise ValueError(f'File not found: {args.get("path")}')
            if operation in ('save', 'export_vrm'):
                if fp.exists() and args.get('replace') is not True:
                    raise ValueError('File exists; pass replace=true to overwrite.')
                fp.parent.mkdir(parents=True, exist_ok=True)
            if operation != 'export_vrm':
                args.pop('replace', None)
            args['path'] = str(fp)
        if operation in ('export_vrm', 'set_vrm_license'):
            if args.get('license_preset', 'commercial_modifiable') not in VRM_PRESETS:
                raise ValueError('license_preset must be commercial_modifiable or restrictive.')
        if operation == 'export_vrm':
            if args.get('format', '1.0') not in ('1.0', '0.0'):
                raise ValueError('format must be "1.0" or "0.0".')
            args['format'] = args.get('format', '1.0')
            for f in ('title', 'author'):
                v = args.get(f)
                if not isinstance(v, str) or not v.strip() or len(v) > 200:
                    raise ValueError(f'export_vrm requires {f} (1..200 chars).')
        if operation == 'main_menu':
            if args.get('discard_changes') is not True:
                raise ValueError('Pass discard_changes=true to return to main menu.')
            args = {}
        if operation in ('screenshot', 'preset_preview_list', 'preset_preview_range'):
            args['mode'] = 'inline'
        return operation, args

    def _filter_content(self, raw):
        content = []
        total_img = 0
        for item in raw.get('content', [])[:24]:
            if item.get('type') == 'text':
                txt = item.get('text', '')
                try:
                    txt = json.dumps(redact_json(json.loads(txt)), ensure_ascii=False)
                except ValueError:
                    txt = redact_text(txt)[:16000]
                content.append({'type': 'text', 'text': txt})
            elif item.get('type') == 'image' and item.get('mimeType') == 'image/png':
                clean_b64 = strip_png_base64(item['data'])
                total_img += len(clean_b64)
                if total_img > 11 * 1024 ** 2:
                    raise ValueError('VRoid preview batch exceeds size limit.')
                content.append({'type': 'image', 'mimeType': 'image/png', 'data': clean_b64})
        return {'content': content, 'isError': bool(raw.get('isError'))}

    def call(self, project_id, root, operation, arguments=None, *, peer_id='local'):
        op, args = self._validate(root, operation, arguments or {})
        if op == 'set_vrm_license':
            with self.lock:
                receipt = set_vrm_license(args['path'], args.get('license_preset', 'commercial_modifiable'))
            return {'saved': True, 'path': arguments['path'], **receipt}
        self._ensure_started()
        if op in ('camera', 'screenshot', 'preset_preview_list', 'preset_preview_range') and self.process:
            self.process.show_without_focus()
        if op == 'status':
            raw = self._rpc('tools/call', {'name': 'status', 'arguments': args}, timeout=10)
            return _annotate_state(self._filter_content(raw), op)
        if not self.lock.acquire(blocking=False):
            raise ValueError('VRoid is busy; check status before sending another edit.')
        try:
            if op == 'export_vrm':
                call_args = {k: v for k, v in args.items() if k != 'license_preset'}
                raw = self._rpc('tools/call', {'name': 'export_vrm', 'arguments': call_args}, timeout=285)
                filtered = self._filter_content(raw)
                if filtered['isError']:
                    return filtered
                dest = safe_inside(root, arguments['path'])
                if not dest.is_file():
                    raise ValueError('VRM export did not produce output file.')
                receipt = set_vrm_license(dest, args.get('license_preset', 'commercial_modifiable'))
                art = self.engine.artifacts.register_file(
                    dest, dest.name, peer_id=peer_id, project_id=project_id, strip_png=False,
                )
                return {'saved': True, 'path': arguments['path'], 'artifact': art, **receipt}
            raw = self._rpc('tools/call', {'name': op, 'arguments': args})
            return _annotate_state(self._filter_content(raw), op)
        finally:
            self.lock.release()

    def stop(self):
        with self.lock:
            if self.process:
                self.process.stop()
                self.process.close()
                self.process = None
                self.verified = False
        return {'stopped': True}


class VroidEngine:
    """Multi-project VRoid Studio coordinator (fixes v1 Harbor's broken vroid.operate bug)."""

    def __init__(self, config_store, workspaces, artifacts, scheduler, guard, process_factory=ManagedProcess):
        self.config_store = config_store
        self.workspaces = workspaces
        self.artifacts = artifacts
        self.scheduler = scheduler
        self.guard = guard
        self.process_factory = process_factory
        self._lock = threading.RLock()
        self.sessions = {}
        self.base = _VroidSession(self)
        self.legacy_owner = None

    def executable(self):
        with self.config_store.lock:
            return self.config_store.data.get('engines', {}).get('vroid_executable', '')

    def status(self):
        exe = pathlib.Path(self.executable()) if self.executable() else None
        installed = bool(exe and exe.is_file())
        with self._lock:
            active = sum(1 for s in self.sessions.values() if s.process and s.process.poll() is None)
        return {
            'engine': 'vroid',
            'installed': installed,
            'network_isolated': bool(installed and self.guard.ready('vroid')),
            'running': active,
        }

    def assign_ports(self, session):
        with self._lock:
            claimed = {p for s in self.sessions.values() for p in s.ports if s is not session}
            chosen = []
            for _ in range(64):
                with socket.socket() as sock:
                    sock.bind(('127.0.0.1', 0))
                    port = sock.getsockname()[1]
                if port not in claimed and port not in chosen:
                    chosen.append(port)
                if len(chosen) == 2:
                    session.ports = tuple(chosen)
                    return session.ports
            raise ValueError('Could not allocate local ports for VRoid session.')

    def _session_for(self, root):
        with self._lock:
            if root not in self.sessions:
                exe = pathlib.Path(self.executable()) if self.executable() else pathlib.Path('')
                marker = exe.parent / 'BepInEx/plugins/toolkit-export.json'
                try:
                    isolated = json.loads(marker.read_text(encoding='utf-8')).get('project_sessions') is True
                except (OSError, ValueError):
                    isolated = False
                if isolated:
                    sdir = self.config_store.data_dir / 'vroid-sessions' / hashlib.sha256(str(root).encode()).hexdigest()[:16]
                    self.sessions[root] = _VroidSession(self, sdir)
                else:
                    if self.legacy_owner not in (None, root):
                        raise ValueError('Stop the active VRoid session before opening another project.')
                    self.legacy_owner = root
                    self.sessions[root] = self.base
            return self.sessions[root]

    @staticmethod
    def tools_catalog():
        return {
            'operations': sorted(VROID_FIELDS),
            'arguments': {k: sorted(v) for k, v in VROID_FIELDS.items()},
            'workflow': 'state -> create(gender=female|male) or open(path) -> categories/presets/select_preset/set_param -> camera/screenshot -> save(.vroid) -> export_vrm(.vrm).',
        }

    def call(self, project_id, operation, arguments=None, *, peer=None):
        ws, root = self.workspaces.resolve(project_id, peer=peer)
        if ws.get('read_only') and operation in ('save', 'export_vrm', 'set_vrm_license'):
            raise ValueError('Workspace is read-only; VRoid cannot write files inside it.')
        local_only = operation == 'set_vrm_license'
        with self.scheduler.operation(root, None if local_only else ('vroid', root, project_id), engine='vroid', busy_timeout=30):
            sess = _VroidSession(self) if local_only else self._session_for(root)
            res = sess.call(project_id, root, operation, arguments, peer_id=ws['peer_id'])
            if not local_only and sess.process is not None:
                self.scheduler.track(('vroid', root, project_id), sess.process)
            return res

    def stop(self, project_id, *, discard_changes=False, peer=None):
        if discard_changes is not True:
            raise ValueError('Save edits first, then set discard_changes=true to stop VRoid.')
        _, root = self.workspaces.resolve(project_id, peer=peer)
        with self.scheduler.operation(root, busy_timeout=30):
            with self._lock:
                sess = self.sessions.pop(root, None)
                if self.legacy_owner == root:
                    self.legacy_owner = None
            return sess.stop() if sess else {'stopped': True}

    def reap(self):
        with self._lock:
            for root, sess in list(self.sessions.items()):
                if sess.process is not None and sess.process.poll() is not None:
                    sess.process.close()
                    sess.process = None
                    self.sessions.pop(root, None)
                    if self.legacy_owner == root:
                        self.legacy_owner = None

    def stop_all(self):
        with self._lock:
            items = list(self.sessions.values())
            self.sessions.clear()
            self.legacy_owner = None
        for sess in items:
            try:
                sess.stop()
            except Exception:
                pass
