"""Standalone local Web console and Tailscale-only MCP tool gateway."""
import argparse
import base64
import hmac
import http.server
import json
import os
from pathlib import Path
import queue
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser

HERE = (Path(sys._MEIPASS) / 'services/mcp-gateway' if getattr(sys, 'frozen', False)
        else Path(__file__).resolve().parent)
GPU = HERE.parent / 'local-gpu-bridge'
sys.path[:0] = [str(HERE), str(GPU), str(GPU / 'plugin'), str(HERE.parent / 'deploy')]
import tailnet
import policy
import updates
import hub
import registry as reg_mod
from policy import compact


class LocalServer:
    """One trusted local stdio server. Only tools/list and tools/call cross this boundary."""
    def __init__(self, command):
        self.lock = threading.Lock()
        self.replies = queue.Queue(8)
        env = os.environ.copy()
        if getattr(sys, 'frozen', False):
            env.pop('LD_LIBRARY_PATH', None)
            if env.get('LD_LIBRARY_PATH_ORIG'):
                env['LD_LIBRARY_PATH'] = env['LD_LIBRARY_PATH_ORIG']
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, shell=False, env=env,
                                        creationflags=0x08000000 if os.name == 'nt' else 0)
        threading.Thread(target=self.read, daemon=True).start()
        try:
            self.call('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                      'clientInfo': {'name': 'local-console', 'version': '1.0'}})
            self.send({'method': 'notifications/initialized'})
            self.tools = []
            params = {}
            for _ in range(20):
                page = self.call('tools/list', params)
                self.tools.extend(page['tools'])
                if not page.get('nextCursor'):
                    break
                params = {'cursor': page['nextCursor']}
            else:
                raise ValueError('Too many tool pages.')
        except BaseException:
            self.close()
            raise

    def send(self, value):
        self.process.stdin.write((compact({'jsonrpc': '2.0', **value}) + '\n').encode())
        self.process.stdin.flush()

    def read(self):
        try:
            while True:
                line = self.process.stdout.readline(8 * 1024**2)
                if not line.endswith(b'\n'):
                    break
                obj = json.loads(line)
                if 'id' in obj and 'method' not in obj:
                    self.replies.put_nowait(obj)
                elif 'id' in obj:
                    # Never forward sampling, roots, elicitation or upstream server requests.
                    break
        except Exception:
            pass
        finally:
            try:
                self.replies.put_nowait(None)
            except queue.Full:
                pass

    def call(self, method, params):
        with self.lock:
            ident = secrets.token_hex(12)
            self.send({'id': ident, 'method': method, 'params': params})
            try:
                item = self.replies.get(timeout=600 if method == 'tools/call' else 30)
            except queue.Empty:
                self.process.kill()
                raise
            if not item or item.get('id') != ident or 'error' in item:
                raise ValueError()
            return item['result']

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()


class Gateway:
    def __init__(self, backend, root, registry=None):
        self.backend = backend
        self.root = root
        self.registry = registry
        self.lock = threading.RLock()
        self.deploy_lock = threading.Lock()
        self.tools = {}
        self._dispatch = {}
        self._tool_server = {}
        self.rules = {}
        self.budget = 4096
        self.before = self.after = self.calls = 0
        self.listener = None
        self.updater = None
        self.hub = hub.LocalHub()
        self.config = {}
        self.approved_host = None
        self.blocked_count = 0
        self.raw_size = 0
        self.refresh_tools()
        self._load_preferences()

    def _prefs_path(self):
        return (Path(self.root) / 'rules.json') if self.root else None

    def _load_preferences(self):
        path = self._prefs_path()
        if not path or not path.is_file():
            return
        try:
            saved = json.loads(path.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError):
            return
        if not isinstance(saved, dict):
            return
        rules = saved.get('rules')
        budget = saved.get('budget')
        with self.lock:
            if isinstance(rules, dict):
                self.rules = {k: v for k, v in rules.items()
                              if k in self.tools and v in ('summary', 'filtered')}
            if type(budget) is int and 512 <= budget <= 32768:
                self.budget = budget

    def _save_preferences(self):
        path = self._prefs_path()
        if not path:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.lock:
            payload = compact({'rules': dict(sorted(self.rules.items())), 'budget': self.budget})
        tmp = path.with_suffix('.tmp')
        tmp.write_text(payload, encoding='utf-8')
        os.replace(tmp, path)

    def refresh_tools(self):
        tools = {}
        dispatch = {}
        tool_server = {}
        blocked = 0
        raw_size = 0
        use_primary = self.backend is not None and not (self.registry is not None and getattr(self.backend, 'sample', False))
        if use_primary:
            raw_size += len(compact(self.backend.tools).encode())
            for tool in self.backend.tools:
                try:
                    public = policy.public_tool(tool)
                except (KeyError, AttributeError, TypeError, ValueError):
                    blocked += 1
                    continue
                if public['name'] in tools:
                    raise ValueError('Duplicate tool name.')
                tools[public['name']] = public
                dispatch[public['name']] = (self.backend, public['name'], 'primary')
                tool_server[public['name']] = 'primary'
        if self.registry is not None:
            reg_tools, reg_dispatch, reg_blocked, reg_raw = self.registry.collect_tools()
            blocked += reg_blocked
            raw_size += reg_raw
            for qname, pub in reg_tools.items():
                sid = pub.pop('_server', '')
                pub.pop('_raw_name', None)
                if qname in tools:
                    continue
                tools[qname] = pub
                dispatch[qname] = reg_dispatch[qname]
                tool_server[qname] = sid
        with self.lock:
            self.tools = tools
            self._dispatch = dispatch
            self._tool_server = tool_server
            self.blocked_count = blocked
            self.raw_size = raw_size
            self.rules = {k: v for k, v in self.rules.items() if k in self.tools}

    def server_action(self, action, body):
        if self.registry is None:
            raise ValueError('Server registry is not initialized.')
        if action == 'start':
            self.registry.start(body['id'])
        elif action == 'stop':
            self.registry.stop(body['id'], persist_disabled=True)
        elif action == 'restart':
            self.registry.restart(body['id'])
        elif action == 'register':
            self.registry.register(body)
        elif action == 'remove':
            self.registry.remove(body['id'])
        else:
            raise ValueError('Unknown server action.')
        self.refresh_tools()
        return self.state(True)

    def save_server_config(self, sid, cfg):
        if self.registry is None:
            raise ValueError('Server registry is not initialized.')
        res = self.registry.save_config(sid, cfg)
        self.refresh_tools()
        return {**res, 'state': self.state(True)}

    def preferences(self, body):
        rules = body['rules']
        budget = body['budget']
        if (not isinstance(rules, dict) or any(k not in self.tools or v not in ('summary', 'filtered')
                for k, v in rules.items()) or type(budget) is not int or not 512 <= budget <= 32768
                or len(compact([self.tools[k] for k in rules]).encode()) > 512 * 1024):
            raise ValueError()
        with self.lock:
            self.rules = dict(rules)
            self.budget = budget
        self._save_preferences()

    def handle(self, method, params):
        with self.lock:
            if method == 'tools/list':
                return {'tools': [v for k, v in sorted(self.tools.items()) if k in self.rules]}
            name = params.get('name')
            args = params.get('arguments', {})
            if method != 'tools/call' or name not in self.rules or not isinstance(args, dict):
                raise ValueError()
            mode = self.rules[name]
            target_proc, raw_name, _sid = self._dispatch[name]
        raw = target_proc.call(method, {'name': raw_name, 'arguments': args})
        with self.lock:
            if name not in self.rules:
                raise ValueError()
            reply = policy.result(raw, mode == self.rules[name] == 'filtered', self.budget)
            self.before += len(compact(raw).encode())
            self.after += len(compact(reply).encode())
            self.calls += 1
            return reply

    def serve_peer(self, config):
        address = tailnet.address(config['host'])
        if not tailnet.accepts(address, config['peer']) or not re.fullmatch('[0-9a-f]{64}', config['token']):
            raise ValueError()
        if self.listener and self.listener.server_address != (address, config['port']):
            raise ValueError()
        self.config = config
        if not self.listener:
            self.listener = Server((address, config['port']), handler(self, None))
            threading.Thread(target=self.listener.serve_forever, daemon=True).start()

    def state(self, network=False):
        with self.lock:
            tools_out = [{**v, 'server': self._tool_server.get(k, 'primary')} for k, v in sorted(self.tools.items())]
            data = {'sample': getattr(self.backend, 'sample', False) and self.registry is None,
                    'tools': tools_out, 'blocked': self.blocked_count,
                    'servers': self.registry.summary(self.rules) if self.registry is not None else [],
                    'rules': self.rules, 'budget': self.budget, 'calls': self.calls,
                    'before': self.before, 'after': self.after, 'raw': self.raw_size,
                    'sent': len(compact(self.handle('tools/list', {})['tools']).encode()),
                    'peer': self.config.get('peer'), 'worker': self.config.get('worker')}
        if network:
            if self.updater:
                info = self.updater.info(HERE)
                data.update(version=updates.VERSION, update=self.updater.status, update_info=info)
            else:
                try:
                    rev = updates.client_record(HERE)['revision']
                except Exception:
                    rev = None
                data.update(version=updates.VERSION, update='等待检查',
                            update_info={'version': updates.VERSION, 'latest': updates.VERSION,
                                         'enabled': False, 'status': '等待检查', 'ready': False,
                                         'apply_requested': False, 'relay_revision': rev})
            try:
                own, peers = tailnet.status()
                data.update(local=own, peers=sorted(peers))
            except Exception:
                data.update(local='', peers=[])
        return data

    def deploy(self, body, probing):
        from transport import SSH, probe
        peer = tailnet.address(body['peer'])
        own, peers = tailnet.status()
        worker, admin, port = body['worker'], body['admin'], body['port']
        if peer == own or peer not in peers or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError()
        if not all(re.fullmatch('[a-z][a-z0-9_]{0,29}', u) for u in (worker, admin)) or worker in ('root', admin):
            raise ValueError()
        plan = {'host': peer, 'ssh_port': port, 'ssh_user': admin}
        if probing:
            self.approved_host = None
            fp = probe(plan)['fingerprint']
            self.approved_host = (plan, worker, fp, time.monotonic())
            return {'fingerprint': fp}
        known = self.approved_host
        self.approved_host = None
        if (not known or known[:3] != (plan, worker, body['fingerprint']) or
                time.monotonic() - known[3] > 600 or body.get('confirmed') is not True):
            raise ValueError()
        connection = SSH(plan, known[2], password=body.get('password'), key_file=body.get('key') or None,
                         key_passphrase=body.get('passphrase'))
        try:
            config = {'host': own, 'peer': peer, 'worker': worker, 'port': 18779, 'token': secrets.token_hex(32)}
            package = {**config, 'admin': admin, 'network': (GPU/'plugin/tailnet.py').read_text(encoding='utf8'),
                       'updater': (HERE/'client_update.py').read_text(encoding='utf8'),
                       'relay': (HERE/'relay.py').read_text(encoding='utf8')}
            script = (HERE/'provision.py').read_bytes()
            prefix = '' if admin == 'root' else 'sudo -n '
            command = prefix + "/usr/bin/python3 -I -c 'import sys,json,base64;data=json.load(sys.stdin);exec(base64.b64decode(data.pop(\"program\")));execute(data)'"
            channel = connection.client.get_transport().open_session(timeout=15)
            channel.settimeout(1900)
            channel.exec_command(command)
            channel.sendall(compact({**package, 'program': base64.b64encode(script).decode()}).encode())
            channel.shutdown_write()
            with channel.makefile('rb') as output:
                result = json.loads(output.read(8192))
            if channel.recv_exit_status() != 0 or result.get('worker') != worker:
                return {'error': result.get('error', '部署失败，请检查管理员权限。')}
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tempfile.NamedTemporaryFile(dir=self.root, delete=False) as stream:
                stream.write(compact(config).encode())
            os.replace(stream.name, self.root/'connection.json')
            self.serve_peer(config)
            # Test the real adapter with the worker UID, never with the installation identity.
            channel = connection.client.get_transport().open_session(timeout=15)
            command = prefix + f'/usr/sbin/runuser -u {worker} -- /usr/bin/python3 -EsB /opt/private-mcp/{worker}/relay.py --check'
            channel.exec_command(command)
            channel.shutdown_write()
            end = time.monotonic() + 35
            while not channel.exit_status_ready() and time.monotonic() < end:
                time.sleep(.1)
            if not channel.exit_status_ready() or channel.recv_exit_status() != 0:
                return {'error':'账号已安装，但受限账号回连失败。请检查 Tailscale 对端、访问策略和 TCP 18779。'}
            return {'command': result['command']}
        finally:
            connection.close()


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def handle_error(self, request, client_address):
        pass


def pick_local_path(mode='folder', initial=''):
    """Open a native OS folder or file picker on the local workstation only."""
    if mode not in ('folder', 'file'):
        raise ValueError('Invalid picker mode.')
    if os.name == 'nt':
        init = str(initial or '').replace("'", "''")
        if mode == 'folder':
            ps = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$d = New-Object System.Windows.Forms.FolderBrowserDialog; "
                f"if ('{init}' -and (Test-Path '{init}')) {{ $d.SelectedPath = '{init}' }}; "
                "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.SelectedPath) }"
            )
        else:
            ps = (
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$d = New-Object System.Windows.Forms.OpenFileDialog; "
                f"if ('{init}' -and (Test-Path '{init}')) {{ $d.InitialDirectory = Split-Path '{init}' -Parent }}; "
                "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($d.FileName) }"
            )
        res = subprocess.run(['powershell.exe', '-NoProfile', '-STA', '-Command', ps],
                             capture_output=True, text=True, timeout=180, creationflags=0x08000000)
        path = res.stdout.strip()
        return {'cancelled': not bool(path), 'path': path}
    raise ValueError('Native picker is currently supported on Windows; enter the path directly.')


def inspect_local_folder(folder_path):
    """Auto-detect project capabilities and Git metadata from any chosen local folder."""
    raw = str(folder_path or '').strip()
    if not raw:
        raise ValueError('请选择有效的本地项目目录。')
    root = Path(raw).resolve()
    if not root.is_dir():
        raise ValueError('所选目录不存在。')
    slug = re.sub(r'[^a-z0-9_-]+', '-', root.name.lower()).strip('-_') or 'project'
    if not re.match(r'^[a-z0-9]', slug):
        slug = 'p-' + slug
    slug = slug[:60]

    detected = []
    godot_subdir = ''
    unity_subdir = ''
    unreal_subdir = ''
    skip_dirs = {'.git', 'node_modules', '__pycache__', '.venv', 'venv', 'Library', 'Temp', 'Obj', 'Logs', '.godot', 'Intermediate', 'Saved', 'Binaries'}

    def walk_limited(base, max_depth=3):
        base_depth = len(base.parts)
        for current, dirs, files in os.walk(base, followlinks=False):
            cur = Path(current)
            depth = len(cur.parts) - base_depth
            dirs[:] = [d for d in sorted(dirs) if d not in skip_dirs and not d.startswith('.')] if depth < max_depth else []
            yield cur, dirs, files

    has_godot = False
    has_unity = False
    has_unreal = False
    has_blender = False
    has_python = False
    for cur, dirs, files in walk_limited(root, 3):
        rel = '' if cur == root else cur.relative_to(root).as_posix()
        fset = set(files)
        if not has_godot and 'project.godot' in fset:
            has_godot = True
            godot_subdir = rel
        if not has_unity and 'ProjectSettings' in dirs and 'Assets' in dirs:
            has_unity = True
            unity_subdir = rel
        if not has_unreal and any(f.endswith('.uproject') for f in files):
            has_unreal = True
            unreal_subdir = rel
        if not has_blender and any(f.endswith('.blend') for f in files):
            has_blender = True
        if not has_python and ('pytest.ini' in fset or 'pyproject.toml' in fset or 'tests' in dirs):
            has_python = True

    for flag, label in [(has_godot, 'Godot'), (has_unity, 'Unity'), (has_unreal, 'Unreal'), (has_blender, 'Blender'), (has_python, 'Python/Tests')]:
        if flag:
            detected.append(label)

    git_enabled = (root / '.git').exists()
    git_branch = 'main'
    git_remote = 'origin'
    if git_enabled:
        try:
            r = subprocess.run(['git', '-C', str(root), 'rev-parse', '--abbrev-ref', 'HEAD'],
                               capture_output=True, text=True, timeout=5, creationflags=0x08000000 if os.name == 'nt' else 0)
            if r.returncode == 0 and r.stdout.strip() and r.stdout.strip() != 'HEAD':
                git_branch = r.stdout.strip()
            r2 = subprocess.run(['git', '-C', str(root), 'remote'],
                                capture_output=True, text=True, timeout=5, creationflags=0x08000000 if os.name == 'nt' else 0)
            if r2.returncode == 0 and r2.stdout.strip():
                remotes = [x.strip() for x in r2.stdout.splitlines() if x.strip()]
                if remotes and 'origin' not in remotes:
                    git_remote = remotes[0]
        except Exception:
            pass

    return {
        'id': slug,
        'name': root.name,
        'root': str(root),
        'detected': detected,
        'godot_subdir': godot_subdir,
        'unity_subdir': unity_subdir,
        'unreal_subdir': unreal_subdir,
        'git': {'enabled': git_enabled, 'remote': git_remote, 'branch': git_branch, 'auto_pull_before_render': git_enabled},
    }


def handler(app, session):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_error(self, code, *args):
            self.send(code, {'error': 'Invalid request.'})

        def send(self, code, data, html=False):
            payload = (data if html else compact(data)).encode()
            self.send_response_only(code)
            self.send_header('Content-Type', ('text/html' if html else 'application/json') + '; charset=utf-8')
            self.send_header('Content-Length', str(len(payload)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            if html:
                self.send_header('Content-Security-Policy', f"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'nonce-{session}'")
            self.end_headers()
            self.wfile.write(payload)

        def dispatch(self):
            self.connection.settimeout(20)
            host = '%s:%s' % self.server.server_address
            if self.headers.get_all('Host') != [host]:
                return self.send_error(403)
            if session:
                if self.command == 'GET' and self.path == '/':
                    page = (HERE/'index.html').read_text(encoding='utf8')
                    return self.send(200, page.replace('__TOKEN__', session), True)
                if self.headers.get_all('Origin') != ['http://' + host] or self.headers.get('X-Session') != session:
                    return self.send_error(403)
            else:
                cfg = app.config
                auth = self.headers.get_all('Authorization', [])
                if (self.path not in ('/mcp', '/client-update') or 'Origin' in self.headers or self.client_address[0] != cfg['peer']
                        or len(auth) != 1 or not hmac.compare_digest(auth[0].encode(), ('Bearer '+cfg['token']).encode())
                        or not tailnet.accepts(self.connection.getsockname()[0], cfg['peer'])):
                    return self.send_error(403)
            if (self.command != 'POST' or self.headers.get_content_type() != 'application/json'
                    or 'Transfer-Encoding' in self.headers or len(self.headers.get_all('Content-Length', [])) != 1):
                return self.send_error(400)
            try:
                size = int(self.headers['Content-Length'])
                max_size = 4 * 1024 * 1024 if (session and self.path == '/hub/gpu/action') else 1024 * 1024
                if not 0 < size <= max_size:
                    raise ValueError()
                body = json.loads(self.rfile.read(size))
                if not isinstance(body, dict):
                    raise ValueError()
                if not session:
                    if self.path == '/client-update':
                        data = updates.client_update(HERE, body['revision'])
                    else:
                        data = app.handle(body['method'], body.get('params', {}))
                elif self.path == '/state':
                    data = app.state(True)
                elif self.path == '/rules':
                    app.preferences(body)
                    data = app.state()
                elif self.path == '/preview':
                    data = policy.result(body['result'], body.get('filtered') is True, app.budget)
                elif self.path == '/updates/check':
                    if not app.updater:
                        app.updater = updates.Updater(app.root or Path.home()/'.private-mcp')
                    app.updater.check_now()
                    data = {'update_info': app.updater.info(HERE)}
                elif self.path == '/updates/apply':
                    applied = app.updater.request_apply() if app.updater else False
                    data = {'applied': applied, 'update_info': app.updater.info(HERE) if app.updater else None}
                elif self.path in ('/servers/start', '/servers/stop', '/servers/restart', '/servers/register', '/servers/remove'):
                    data = app.server_action(self.path.rsplit('/', 1)[1], body)
                elif self.path == '/servers/config-get':
                    if app.registry is None:
                        raise hub.HubError('服务注册中心未初始化。')
                    data = {'id': body['id'], 'config': app.registry.get_config(body['id'])}
                elif self.path == '/servers/config-save':
                    data = app.save_server_config(body['id'], body['config'])
                elif self.path == '/servers/call':
                    if app.registry is None:
                        raise hub.HubError('服务注册中心未初始化。')
                    data = app.registry.call_local(body['server'], body['tool'], body.get('arguments') or {})
                elif self.path == '/local/pick':
                    data = pick_local_path(body.get('mode', 'folder'), body.get('initial', ''))
                elif self.path == '/local/inspect-folder':
                    data = inspect_local_folder(body.get('path', ''))
                elif self.path == '/local/setup-privacy':
                    if app.registry is None or 'gpu' not in app.registry.runtimes:
                        raise hub.HubError('本地执行模块未就绪。')
                    runtime = app.registry.runtimes['gpu'].get_runtime()
                    if runtime is None or not hasattr(runtime, 'native'):
                        raise hub.HubError('本地执行模块不支持一键防火墙隔离配置。')
                    data = runtime.native.setup_privacy()
                elif self.path == '/local/gpu-status':
                    if app.registry is None or 'gpu' not in app.registry.runtimes:
                        raise hub.HubError('本地执行模块未就绪。')
                    runtime = app.registry.runtimes['gpu'].get_runtime()
                    if runtime is None or not hasattr(runtime, 'native'):
                        raise hub.HubError('本地执行模块未就绪。')
                    st = runtime.native.status(local=True)
                    try:
                        comfy = runtime.comfy.status()
                    except Exception:
                        comfy = {'online': False}
                    data = {'status': 'ok', 'comfy': comfy, **st}
                elif self.path == '/servers/probe-ssh':
                    from transport import probe
                    peer = tailnet.address(body['peer'])
                    own, peers = tailnet.status()
                    port = int(body.get('port', 22))
                    user = str(body.get('ssh_user', 'workspace')).strip()
                    if peer == own or peer not in peers or not 1 <= port <= 65535 or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user):
                        raise hub.HubError('请选择同一 Tailscale 私网中的 VPS 节点与有效 SSH 账号/端口。')
                    data = {'fingerprint': probe({'host': peer, 'ssh_port': port, 'ssh_user': user})['fingerprint']}
                elif self.path == '/hub/gpu/state':
                    data = app.hub.gpu_snapshot()
                elif self.path == '/hub/gpu/action':
                    data = app.hub.gpu_action(body.get('action'), body.get('payload'))
                elif self.path == '/hub/toolkit/state':
                    data = app.hub.toolkit_snapshot(
                        include_accounts=body.get('accounts', True) is not False,
                        include_downloads=body.get('downloads', True) is not False,
                        include_deploy=body.get('deploy', False) is True,
                    )
                elif self.path == '/hub/toolkit/action':
                    data = app.hub.toolkit_action(body.get('action'), body.get('payload'))
                elif self.path in ('/hub/sync/probe', '/hub/sync/run'):
                    try:
                        import paramiko
                    except ImportError:
                        return self.send(400, {'error': '请先安装 SSH 依赖。python -m pip install -r services/deploy/requirements.txt'})
                    if not app.deploy_lock.acquire(False):
                        return self.send_error(409)
                    try:
                        data = (app.hub.probe_vps_sync(body) if self.path == '/hub/sync/probe'
                                else app.hub.sync_vps_client(body, GPU, HERE))
                    finally:
                        app.deploy_lock.release()
                elif self.path in ('/probe', '/deploy'):
                    try:
                        import paramiko
                    except ImportError:
                        return self.send(400, {'error':'请先安装 SSH 依赖。python -m pip install -r services/deploy/requirements.txt'})
                    if not app.deploy_lock.acquire(False):
                        return self.send_error(409)
                    try:
                        data = app.deploy(body, self.path == '/probe')
                    finally:
                        app.deploy_lock.release()
                else:
                    return self.send_error(404)
                self.send(200, data)
            except hub.HubError as exc:
                self.send(400, {'error': str(exc) if session else 'Tool unavailable.'})
            except ValueError as exc:
                self.send(400, {'error': (str(exc) or '请检查连接、主机指纹、管理员权限和输入格式。') if session else 'Tool unavailable.'})
            except Exception:
                self.send(400, {'error': '请检查连接、主机指纹、管理员权限和输入格式。' if session else 'Tool unavailable.'})

        do_GET = do_POST = dispatch
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--no-open', action='store_true')
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--data-dir', type=Path, default=Path.home()/'.private-mcp')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        raise ValueError('Invalid loopback port.')
    cmd = args.command[1:] if args.command[:1] == ['--'] else args.command
    if cmd:
        backend = LocalServer(cmd)
        backend.sample = False
        registry = None
    else:
        backend = None
        registry = reg_mod.ServerRegistry(HERE, args.data_dir, LocalServer)
        registry.start_enabled()
    app = Gateway(backend, args.data_dir, registry=registry)
    app.updater = updates.Updater(Path.home()/'.private-mcp')
    app.updater.start()
    restart = None
    try:
        path = args.data_dir/'connection.json'
        if path.exists():
            try:
                app.serve_peer(json.loads(path.read_bytes()))
            except Exception:
                print('Tailscale listener unavailable. Check the network and restart.', flush=True)
        with Server(('127.0.0.1', args.port), handler(app, secrets.token_hex(32))) as server:
            url = f'http://127.0.0.1:{server.server_port}/'
            print('MCP Harbor ' + url, flush=True)
            if not args.no_open:
                webbrowser.open(url)
            server.timeout = 1
            while True:
                server.handle_request()
                if (app.updater.ready and not app.deploy_lock.locked() and
                        (app.updater.apply_requested or ((backend is None or not backend.lock.locked()) and not app.rules))):
                    restart = app.updater.ready
                    break
    except KeyboardInterrupt:
        pass
    finally:
        app.updater.stop.set()
        app.hub.embedded_gpu.stop()
        if app.listener:
            app.listener.shutdown()
            app.listener.server_close()
        if registry is not None:
            registry.close_all()
        if backend is not None:
            backend.close()
    if restart:
        os.execv(restart[0], [*restart, *sys.argv[1:]])


if __name__ == '__main__':
    main()
