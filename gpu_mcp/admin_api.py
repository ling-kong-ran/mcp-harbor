"""Loopback-only (127.0.0.1) Admin JSON API & static UI handler (pure-service control plane)."""
import base64
import copy
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys
import threading

from gpu_mcp import ALL_MODULES, __version__
from gpu_mcp.fingerprint import CPU_PRESETS, GPU_PRESETS, LOCALE_PRESETS, TIMEZONE_PRESETS
from gpu_mcp.sandbox import cleanup_workspace_sandbox
from gpu_mcp.tools import build_tools

_PICK_DIR_LOCK = threading.Lock()


def _suggest_dir_id(path_str, existing_ids=()):
    """Derive a clean lowercase [a-z0-9_-] workspace_id from a folder path."""
    p = pathlib.Path(str(path_str or ''))
    raw_name = (p.name or 'dir').lower()
    slug = re.sub(r'[^a-z0-9_-]+', '-', raw_name).strip('-_')[:48]
    if not slug or not re.match(r'^[a-z0-9]', slug) or slug == 'default':
        slug = 'dir-' + hashlib.sha256(str(p).encode('utf-8', errors='ignore')).hexdigest()[:6]
    taken = set(existing_ids or ())
    if slug not in taken:
        return slug
    for n in range(2, 100):
        cand = f'{slug[:56]}-{n}'
        if cand not in taken:
            return cand
    return f'{slug[:50]}-{secrets.token_hex(3)}'


def pick_directory_native(initial_dir=None, *, timeout=180):
    """Open the OS native file manager folder picker (Windows Explorer / macOS Finder / Linux)."""
    init_str = ''
    if isinstance(initial_dir, str) and initial_dir.strip():
        try:
            ip = pathlib.Path(initial_dir.strip())
            if ip.is_dir():
                init_str = str(ip.resolve())
        except OSError:
            pass

    if os.name == 'nt':
        ps_script = (
            "$ErrorActionPreference = 'Stop'\n"
            "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)\n"
            "Add-Type -AssemblyName System.Windows.Forms\n"
            "Add-Type -AssemblyName System.Drawing\n"
            "$dlg = New-Object System.Windows.Forms.OpenFileDialog\n"
            "$owner = New-Object System.Windows.Forms.Form\n"
            "try {\n"
            "  $dlg.Title = '选择要放行的目录'\n"
            "  $dlg.ValidateNames = $false\n"
            "  $dlg.CheckFileExists = $false\n"
            "  $dlg.CheckPathExists = $true\n"
            "  $dlg.FileName = '选择此目录'\n"
            "  $dlg.Filter = 'Folders|*.this.is.not.a.file'\n"
            "  if ($env:GPU_MCP_PICK_INIT_B64) {\n"
            "    $init = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:GPU_MCP_PICK_INIT_B64))\n"
            "    if ($init -and (Test-Path -LiteralPath $init -PathType Container)) { $dlg.InitialDirectory = $init }\n"
            "  }\n"
            "  $owner.ShowInTaskbar = $false\n"
            "  $owner.TopMost = $true\n"
            "  $owner.StartPosition = 'CenterScreen'\n"
            "  $owner.Size = New-Object System.Drawing.Size(1, 1)\n"
            "  $owner.Opacity = 0\n"
            "  $owner.Show()\n"
            "  $owner.Activate()\n"
            "  if ($dlg.ShowDialog($owner) -eq [Windows.Forms.DialogResult]::OK) {\n"
            "    $chosen = $dlg.FileName\n"
            "    if (-not (Test-Path -LiteralPath $chosen -PathType Container)) { $chosen = [IO.Path]::GetDirectoryName($chosen) }\n"
            "    @{cancelled=$false; path=$chosen} | ConvertTo-Json -Compress\n"
            "  } else {\n"
            "    @{cancelled=$true} | ConvertTo-Json -Compress\n"
            "  }\n"
            "} finally {\n"
            "  $dlg.Dispose()\n"
            "  $owner.Dispose()\n"
            "}\n"
        )
        env = dict(os.environ)
        env['GPU_MCP_PICK_INIT_B64'] = base64.b64encode(init_str.encode('utf-8')).decode('ascii') if init_str else ''
        proc = subprocess.run(
            ['powershell.exe', '-NoProfile', '-STA', '-Command', ps_script],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            env=env, timeout=timeout, creationflags=0x08000000,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            raise ValueError('Could not open Windows folder picker.')
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        if res.get('cancelled') or not res.get('path'):
            return None
        return os.path.normpath(str(res['path']))

    if sys.platform == 'darwin':
        osa = 'POSIX path of (choose folder with prompt "Select folder to approve")'
        proc = subprocess.run(
            ['/usr/bin/osascript', '-e', osa],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return os.path.normpath(proc.stdout.strip())

    # Linux: try zenity -> kdialog -> tkinter subprocess
    if shutil.which('zenity'):
        cmd = ['zenity', '--file-selection', '--directory', '--title=Select folder to approve']
        if init_str:
            cmd.append(f'--filename={init_str}/')
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
        return os.path.normpath(proc.stdout.strip()) if proc.returncode == 0 and proc.stdout.strip() else None
    if shutil.which('kdialog'):
        proc = subprocess.run(
            ['kdialog', '--getexistingdirectory', init_str or str(pathlib.Path.home())],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout,
        )
        return os.path.normpath(proc.stdout.strip()) if proc.returncode == 0 and proc.stdout.strip() else None
    tk_code = (
        'import sys, tkinter as tk; from tkinter import filedialog; '
        'r = tk.Tk(); r.withdraw(); r.attributes("-topmost", True); '
        'p = filedialog.askdirectory(initialdir=sys.argv[1] or None, title="Select folder to approve"); '
        'r.destroy(); print(p or "")'
    )
    proc = subprocess.run(
        [sys.executable, '-c', tk_code, init_str],
        capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout,
    )
    if proc.returncode == 0:
        out = proc.stdout.strip()
        return os.path.normpath(out) if out else None
    raise ValueError('No desktop folder picker available on this host (install zenity/kdialog or type path directly).')


def pick_file_native(initial_path=None, *, title='选择可执行文件', timeout=180):
    """Open the OS native file picker (for selecting python.exe / engine executables)."""
    init_dir = ''
    if isinstance(initial_path, str) and initial_path.strip():
        try:
            ip = pathlib.Path(initial_path.strip())
            cand = ip if ip.is_dir() else ip.parent
            if cand.is_dir():
                init_dir = str(cand.resolve())
        except OSError:
            pass

    if os.name == 'nt':
        ps_script = (
            "$ErrorActionPreference = 'Stop'\n"
            "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)\n"
            "Add-Type -AssemblyName System.Windows.Forms\n"
            "Add-Type -AssemblyName System.Drawing\n"
            "$dlg = New-Object System.Windows.Forms.OpenFileDialog\n"
            "$owner = New-Object System.Windows.Forms.Form\n"
            "try {\n"
            "  $dlg.Title = '选择 Python 或引擎可执行文件'\n"
            "  $dlg.CheckFileExists = $true\n"
            "  $dlg.Filter = 'Executable (*.exe)|*.exe|All files (*.*)|*.*'\n"
            "  if ($env:GPU_MCP_PICK_INIT_B64) {\n"
            "    $init = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:GPU_MCP_PICK_INIT_B64))\n"
            "    if ($init -and (Test-Path -LiteralPath $init -PathType Container)) { $dlg.InitialDirectory = $init }\n"
            "  }\n"
            "  $owner.ShowInTaskbar = $false\n"
            "  $owner.TopMost = $true\n"
            "  $owner.StartPosition = 'CenterScreen'\n"
            "  $owner.Size = New-Object System.Drawing.Size(1, 1)\n"
            "  $owner.Opacity = 0\n"
            "  $owner.Show()\n"
            "  $owner.Activate()\n"
            "  if ($dlg.ShowDialog($owner) -eq [Windows.Forms.DialogResult]::OK) {\n"
            "    @{cancelled=$false; path=$dlg.FileName} | ConvertTo-Json -Compress\n"
            "  } else {\n"
            "    @{cancelled=$true} | ConvertTo-Json -Compress\n"
            "  }\n"
            "} finally {\n"
            "  $dlg.Dispose()\n"
            "  $owner.Dispose()\n"
            "}\n"
        )
        env = dict(os.environ)
        env['GPU_MCP_PICK_INIT_B64'] = base64.b64encode(init_dir.encode('utf-8')).decode('ascii') if init_dir else ''
        proc = subprocess.run(
            ['powershell.exe', '-NoProfile', '-STA', '-Command', ps_script],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            env=env, timeout=timeout, creationflags=0x08000000,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            raise ValueError('Could not open Windows file picker.')
        res = json.loads(proc.stdout.strip().splitlines()[-1])
        if res.get('cancelled') or not res.get('path'):
            return None
        return os.path.normpath(str(res['path']))

    if sys.platform == 'darwin':
        osa = 'POSIX path of (choose file with prompt "Select executable")'
        proc = subprocess.run(
            ['/usr/bin/osascript', '-e', osa],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout,
        )
        return os.path.normpath(proc.stdout.strip()) if proc.returncode == 0 and proc.stdout.strip() else None

    if shutil.which('zenity'):
        cmd = ['zenity', '--file-selection', '--title=Select executable']
        if init_dir:
            cmd.append(f'--filename={init_dir}/')
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
        return os.path.normpath(proc.stdout.strip()) if proc.returncode == 0 and proc.stdout.strip() else None
    if shutil.which('kdialog'):
        proc = subprocess.run(
            ['kdialog', '--getopenfilename', init_dir or str(pathlib.Path.home())],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout,
        )
        return os.path.normpath(proc.stdout.strip()) if proc.returncode == 0 and proc.stdout.strip() else None
    raise ValueError('No desktop file picker available on this host; type path directly.')


def _open_directory_native(folder_path):
    target = pathlib.Path(folder_path).resolve()
    if not target.is_dir():
        raise ValueError('Directory does not exist on host.')
    if os.name == 'nt':
        os.startfile(str(target))
    elif sys.platform == 'darwin':
        subprocess.Popen(['/usr/bin/open', str(target)])
    else:
        opener = shutil.which('xdg-open')
        if not opener:
            raise ValueError('xdg-open is not installed on this host.')
        subprocess.Popen([opener, str(target)])


def _schema_stats(modules, mode='compact'):
    tools = build_tools(modules, mode=mode)
    size = len(json.dumps(tools, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
    return {'tool_count': len(tools), 'schema_bytes': size, 'est_tokens': max(1, size // 4)}


def make_admin_handler(runtime, server, session_token):
    html_path = pathlib.Path(__file__).with_name('admin.html')

    class AdminHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        server_version = 'GpuMcpAdmin'
        sys_version = ''

        def setup(self):
            super().setup()
            self.connection.settimeout(210)

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, payload, *, is_html=False):
            body = payload.encode('utf-8') if is_html else json.dumps(payload, ensure_ascii=False).encode('utf-8')
            self.send_response_only(code)
            self.send_header('Content-Type', ('text/html' if is_html else 'application/json') + '; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            if is_html:
                self.send_header(
                    'Content-Security-Policy',
                    f"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; "
                    f"connect-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-{session_token}'",
                )
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            size = int(self.headers.get('Content-Length', '0'))
            if size < 0 or size > 4 * 1024 * 1024:
                raise ValueError('Invalid admin payload size.')
            if size == 0:
                return {}
            val = json.loads(self.rfile.read(size))
            if not isinstance(val, dict):
                raise ValueError('Expected JSON object.')
            return val

        def _snapshot(self):
            with runtime.config_store.lock:
                cfg = copy.deepcopy(runtime.config_store.data)
            ts_own, ts_peers = runtime.ts_cache.status()
            return {
                'version': __version__,
                'all_modules': list(ALL_MODULES),
                'port': cfg.get('port', 18780),
                'workspace_ttl_days': cfg.get('workspace_ttl_days', 14),
                'listeners': sorted(server.remote_servers.keys()),
                'tailscale': {'own': ts_own, 'peers': sorted(ts_peers)},
                'metrics': runtime.scheduler.local_metrics(),
                'engines_status': runtime.engines_status(admin=True),
                'engines_config': cfg.get('engines', {}),
                'device_profile': cfg.get('device_profile', {}),
                'device_presets': {
                    'gpus': list(GPU_PRESETS),
                    'cpus': list(CPU_PRESETS),
                    'timezones': list(TIMEZONE_PRESETS),
                    'locales': list(LOCALE_PRESETS),
                },
                'privacy_setup': dict(runtime.privacy_setup),
                'peers': cfg.get('peers', []),
                'allowed_dirs': cfg.get('allowed_dirs', []),
                'workspaces': runtime.workspaces.list_workspaces(include_all_peers=True),
                'compact_schema': _schema_stats(ALL_MODULES, mode='compact'),
                'flat_schema': _schema_stats(ALL_MODULES, mode='flat'),
                'jobs': runtime.jobs.list_recent(admin=True, limit=40),
                'workflows': runtime.comfy.list_workflows(full=False).get('workflows', []),
            }

        def _dispatch(self):
            host = f'127.0.0.1:{self.server.server_port}'
            if self.headers.get_all('Host') != [host]:
                return self._send(403, {'error': 'Forbidden host.'})

            if self.command == 'GET' and self.path == '/':
                page = html_path.read_text(encoding='utf-8').replace('__ADMIN_TOKEN__', session_token)
                return self._send(200, page, is_html=True)

            if self.headers.get('X-Admin-Token') is None or not hmac.compare_digest(
                self.headers.get('X-Admin-Token', '').encode('utf-8'),
                session_token.encode('utf-8'),
            ):
                return self._send(403, {'error': 'Missing or invalid admin session token.'})
            if self.command == 'POST' and self.headers.get_all('Origin') != [f'http://{host}']:
                return self._send(403, {'error': 'Invalid Origin.'})

            try:
                if self.command == 'GET' and self.path == '/api/state':
                    return self._send(200, self._snapshot())
                if self.command != 'POST':
                    return self._send(404, {'error': 'Unknown route.'})

                body = self._read_json()

                if self.path == '/api/peers/save':
                    peer = runtime.config_store.upsert_peer(body)
                    bind = server.sync_listeners()
                    return self._send(200, {'peer': peer, 'listeners': bind, 'state': self._snapshot()})

                if self.path == '/api/peers/delete':
                    runtime.config_store.delete_peer(body['id'])
                    server.sync_listeners()
                    return self._send(200, {'state': self._snapshot()})

                if self.path == '/api/peers/rotate-token':
                    pid = body['id']
                    with runtime.config_store.lock:
                        p = next((x for x in runtime.config_store.data.get('peers', []) if x['id'] == pid), None)
                        if not p:
                            raise ValueError('Unknown peer id.')
                        p['token'] = secrets.token_hex(32)
                        runtime.config_store.save()
                    return self._send(200, {'state': self._snapshot()})

                if self.path == '/api/workspaces/delete':
                    runtime.workspaces.delete_workspace(body['workspace_id'], peer_id_override=body['peer_id'])
                    return self._send(200, {'state': self._snapshot()})

                if self.path == '/api/workspaces/prune':
                    removed = runtime.workspaces.prune_idle(max_age_seconds=0 if body.get('all') else None)
                    return self._send(200, {'removed': removed, 'state': self._snapshot()})

                if self.path == '/api/pick-directory':
                    if not _PICK_DIR_LOCK.acquire(blocking=False):
                        raise ValueError('Folder picker is already open; finish or cancel it first.')
                    try:
                        chosen = pick_directory_native(body.get('initial_dir'))
                    finally:
                        _PICK_DIR_LOCK.release()
                    if not chosen:
                        return self._send(200, {'cancelled': True})
                    with runtime.config_store.lock:
                        existing_ids = {d.get('id') for d in runtime.config_store.data.get('allowed_dirs') or [] if isinstance(d, dict)}
                    return self._send(200, {
                        'cancelled': False,
                        'path': chosen,
                        'name': pathlib.Path(chosen).name or chosen,
                        'suggested_id': _suggest_dir_id(chosen, existing_ids),
                    })

                if self.path == '/api/pick-file':
                    if not _PICK_DIR_LOCK.acquire(blocking=False):
                        raise ValueError('File picker is already open; finish or cancel it first.')
                    try:
                        chosen = pick_file_native(body.get('initial_path'))
                    finally:
                        _PICK_DIR_LOCK.release()
                    if not chosen:
                        return self._send(200, {'cancelled': True})
                    return self._send(200, {'cancelled': False, 'path': chosen})

                if self.path == '/api/open-directory':
                    target_path = None
                    if body.get('dir_id'):
                        with runtime.config_store.lock:
                            hit = next((d for d in runtime.config_store.data.get('allowed_dirs') or [] if d.get('id') == body['dir_id']), None)
                        if not hit:
                            raise ValueError('Unknown approved directory id.')
                        target_path = hit['path']
                    elif body.get('peer_id') and body.get('workspace_id'):
                        _, _, target_path = runtime.workspaces._safe_workspace_root(body['peer_id'], body['workspace_id'])
                    else:
                        raise ValueError('Provide dir_id or (peer_id, workspace_id).')
                    _open_directory_native(target_path)
                    return self._send(200, {'opened': True})

                if self.path == '/api/allowed-dirs/save':
                    payload = dict(body)
                    with runtime.config_store.lock:
                        existing_dirs = list(runtime.config_store.data.get('allowed_dirs') or [])
                        peers_all = list(runtime.config_store.data.get('peers') or [])
                    if not str(payload.get('id') or '').strip():
                        existing_ids = {d.get('id') for d in existing_dirs if isinstance(d, dict)}
                        payload['id'] = _suggest_dir_id(payload.get('path', ''), existing_ids)
                    if not str(payload.get('name') or '').strip() and payload.get('path'):
                        payload['name'] = pathlib.Path(str(payload['path'])).name or payload['id']
                    if not payload.get('allowed_peers'):
                        enabled_ids = [p['id'] for p in peers_all if p.get('enabled', True)]
                        payload['allowed_peers'] = enabled_ids or [p['id'] for p in peers_all]
                        if not payload['allowed_peers']:
                            raise ValueError('Add at least one peer first before approving a directory.')
                    entry = runtime.config_store.upsert_allowed_dir(payload)
                    runtime.sync_fingerprint_protection()
                    return self._send(200, {'allowed_dir': entry, 'state': self._snapshot()})

                if self.path == '/api/allowed-dirs/delete':
                    removed = runtime.config_store.delete_allowed_dir(body['id'])
                    cleanup_workspace_sandbox(removed['path'])
                    return self._send(200, {'state': self._snapshot()})

                if self.path == '/api/device-profile/save':
                    prof = runtime.config_store.update_device_profile(body)
                    runtime.sync_fingerprint_protection()
                    return self._send(200, {'device_profile': prof, 'state': self._snapshot()})

                if self.path == '/api/device-profile/randomize':
                    prof = runtime.config_store.randomize_device_profile(
                        gpu_name=body.get('gpu_name') or None,
                        strategy=body.get('strategy') or None,
                    )
                    runtime.sync_fingerprint_protection()
                    return self._send(200, {'device_profile': prof, 'state': self._snapshot()})

                if self.path == '/api/engines/save':
                    eng = runtime.config_store.update_engines(body)
                    runtime.scheduler.configure(eng.get('render_concurrency'))
                    runtime.sync_fingerprint_protection()
                    runtime.guard.invalidate()
                    runtime.ensure_default_privacy()
                    return self._send(200, {'engines': eng, 'state': self._snapshot()})

                if self.path == '/api/privacy/setup':
                    return self._send(200, runtime.trigger_privacy_setup())

                if self.path == '/api/privacy/refresh':
                    runtime.guard.invalidate()
                    return self._send(200, {'state': self._snapshot()})

                if self.path == '/api/editors/stop-all':
                    runtime.stop_all_editors()
                    return self._send(200, {'state': self._snapshot()})

                if self.path == '/api/jobs/cancel':
                    runtime.jobs.cancel(body['job_id'], admin=True)
                    return self._send(200, {'state': self._snapshot()})

                return self._send(404, {'error': 'Unknown admin endpoint.'})
            except Exception as exc:
                return self._send(400, {'error': str(exc)[:600]})

        do_GET = do_POST = _dispatch

    return AdminHandler
