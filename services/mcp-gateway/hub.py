"""Loopback-only aggregator connecting MCP Harbor to Local GPU Bridge and Orca Toolkit.

Strictly connects to 127.0.0.1 over allowlisted routes without crossing proxies or
exposing local admin tokens to browser code or remote Tailscale peers.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time
import urllib.error
import urllib.request


class HubError(Exception):
    """Safe, user-facing local hub error."""


class LoopbackClient:
    """Authenticated loopback JSON client with automatic CSRF session-token refresh."""

    def __init__(self, name, port, token_header, token_patterns, get_routes, post_routes,
                 host='127.0.0.1', timeout=20):
        self.name = name
        self.host = host
        self.port = int(port)
        self.token_header = token_header
        self.token_patterns = tuple(token_patterns)
        self.get_routes = frozenset(get_routes)
        self.post_routes = frozenset(post_routes)
        self.timeout = timeout
        self._token = None
        self._lock = threading.Lock()
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @property
    def base(self):
        return f'http://{self.host}:{self.port}'

    def _raw(self, route, body=None, token=None, timeout=None):
        data = None if body is None else json.dumps(body, ensure_ascii=False).encode('utf-8')
        headers = {'Host': f'{self.host}:{self.port}'}
        if token:
            headers[self.token_header] = token
        if data is not None:
            headers['Content-Type'] = 'application/json'
            headers['Origin'] = self.base
        req = urllib.request.Request(self.base + route, data=data, headers=headers,
                                     method='POST' if data is not None else 'GET')
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                return resp.status, resp.read(12 * 1024 * 1024).decode('utf-8', errors='replace')
        except urllib.error.HTTPError as err:
            text = err.read(65536).decode('utf-8', errors='replace')
            err.close()
            return err.code, text
        except (urllib.error.URLError, TimeoutError, OSError):
            raise HubError(f'{self.name}（{self.base}）当前未运行或无法连接。') from None

    def _acquire_token(self, force=False):
        with self._lock:
            if self._token and not force:
                return self._token
            status, html = self._raw('/', timeout=5)
            if status != 200:
                raise HubError(f'{self.name} 管理会话不可用（HTTP {status}）。')
            for pattern in self.token_patterns:
                match = re.search(pattern, html)
                if match:
                    self._token = match.group(1)
                    return self._token
            raise HubError(f'无法读取 {self.name} 的本机会话令牌。')

    def request(self, route, body=None, timeout=None):
        allowed = self.get_routes if body is None else self.post_routes
        if route not in allowed:
            raise HubError(f'不允许的 {self.name} 管理路由：{route}')
        token = self._acquire_token()
        status, text = self._raw(route, body=body, token=token, timeout=timeout)
        if status == 403:
            token = self._acquire_token(force=True)
            status, text = self._raw(route, body=body, token=token, timeout=timeout)
        try:
            payload = json.loads(text) if text else {}
        except ValueError:
            raise HubError(f'{self.name} 返回了无效的 JSON 响应。') from None
        if status < 200 or status >= 300:
            message = payload.get('error') if isinstance(payload, dict) else None
            raise HubError(str(message or f'{self.name} 请求失败（HTTP {status}）。')[:500])
        return payload


GPU_GET_ROUTES = ('/api/native', '/api/workflows')
GPU_POST_ROUTES = (
    '/api/native/project',
    '/api/native/render-capacity',
    '/api/native/setup',
    '/api/native/git',
    '/api/native/unity-start',
    '/api/native/unity-stop',
    '/api/native/stop-blender',
    '/api/native/blender-cancel',
    '/api/native/stop-vroid',
    '/api/import',
)
GPU_ACTIONS = {
    'project': '/api/native/project',
    'render-capacity': '/api/native/render-capacity',
    'setup': '/api/native/setup',
    'git': '/api/native/git',
    'unity-start': '/api/native/unity-start',
    'unity-stop': '/api/native/unity-stop',
    'stop-blender': '/api/native/stop-blender',
    'blender-cancel': '/api/native/blender-cancel',
    'stop-vroid': '/api/native/stop-vroid',
    'import': '/api/import',
}

TOOLKIT_GET_ROUTES = (
    '/api/status',
    '/api/accounts',
    '/api/downloads/jobs',
    '/api/deploy/state',
)
TOOLKIT_POST_ROUTES = (
    '/api/settings',
    '/api/accounts/refresh',
    '/api/accounts/select',
    '/api/accounts/disable',
    '/api/downloads/jobs',
    '/api/downloads/action',
    '/api/downloads/pause-all',
    '/api/downloads/remote-browse',
    '/api/downloads/remote-location',
    '/api/downloads/choose-folder',
    '/api/downloads/open-folder',
    '/api/deploy/create',
    '/api/deploy/probe',
    '/api/deploy/connect',
    '/api/deploy/run',
    '/api/deploy/get',
    '/api/deploy/export',
    '/api/deploy-local/choose-folder',
    '/api/deploy-local/verify-client',
    '/api/deploy-local/install',
    '/api/deploy-local/gpu-install',
)
TOOLKIT_ACTIONS = {
    'settings': '/api/settings',
    'accounts-refresh': '/api/accounts/refresh',
    'accounts-select': '/api/accounts/select',
    'accounts-disable': '/api/accounts/disable',
    'downloads-create': '/api/downloads/jobs',
    'downloads-action': '/api/downloads/action',
    'downloads-pause-all': '/api/downloads/pause-all',
    'downloads-browse': '/api/downloads/remote-browse',
    'downloads-location': '/api/downloads/remote-location',
    'downloads-choose-folder': '/api/downloads/choose-folder',
    'downloads-open-folder': '/api/downloads/open-folder',
    'deploy-create': '/api/deploy/create',
    'deploy-probe': '/api/deploy/probe',
    'deploy-connect': '/api/deploy/connect',
    'deploy-run': '/api/deploy/run',
    'deploy-get': '/api/deploy/get',
    'deploy-export': '/api/deploy/export',
    'deploy-local-choose-folder': '/api/deploy-local/choose-folder',
    'deploy-local-verify-client': '/api/deploy-local/verify-client',
    'deploy-local-install': '/api/deploy-local/install',
    'deploy-local-gpu-install': '/api/deploy-local/gpu-install',
}


class EmbeddedGpuRuntime:
    """Hosts Local GPU Bridge directly inside MCP Harbor without spawning a separate 18773 admin web server."""

    def __init__(self, config_path=None):
        self.config_path = Path(config_path) if config_path else default_gpu_config_path()
        self.bridge = None
        self.server = None
        self._lock_handle = None
        self._lock = threading.Lock()

    @property
    def running(self):
        return self.bridge is not None and self.server is not None

    def start(self, config_path=None):
        with self._lock:
            if self.running:
                return {'started': True, 'mode': 'embedded'}
            cfg_file = Path(config_path) if config_path else self.config_path
            if not cfg_file.is_file():
                raise HubError(f'未找到 GPU Bridge 配置文件（{cfg_file}）。请先完成本机 GPU 初始化配置。')
            import bridge as bridge_mod
            import tailnet
            config = json.loads(cfg_file.read_text(encoding='utf-8'))
            config['_config_file'] = str(cfg_file.resolve())
            tailnet.address(config['listen'])
            peers = config.get('allowed_peers')
            if not isinstance(peers, list) or not peers or any(tailnet.address(ip) == config['listen'] for ip in peers):
                raise HubError('GPU Bridge 配置缺少有效的 Tailscale 对端地址。')
            if len(config.get('token', '')) < 32:
                raise HubError('GPU Bridge 令牌长度不足 32 位。')
            root = Path(config['data_dir'])
            root.mkdir(parents=True, exist_ok=True)
            try:
                handle = bridge_mod.acquire_instance_lock(root)
            except RuntimeError as exc:
                raise HubError('检测到外部 Local GPU Bridge 已在运行，已保持现有服务不冲突。') from exc
            try:
                instance = bridge_mod.Bridge(config)
                server = bridge_mod.Server((config['listen'], config['port']), bridge_mod.make_handler(instance))
                bridge_mod.atomic_json(root / 'process.json', {'pid': os.getpid(), 'started_at': time.time(), 'embedded_in': 'mcp-harbor'})
                threading.Thread(target=server.serve_forever, name='harbor-gpu-api', daemon=True).start()
                threading.Thread(target=instance.maintain, name='harbor-gpu-maint', daemon=True).start()
                try:
                    from comfy_startup import start_background
                    start_background(config)
                except Exception:
                    pass
                if config.get('auto_setup_privacy', True) and os.name == 'nt':
                    instance.native.setup_privacy()
                self._lock_handle = handle
                self.bridge = instance
                self.server = server
                return {'started': True, 'mode': 'embedded', 'listen': config['listen'], 'port': config['port']}
            except Exception as exc:
                try:
                    handle.close()
                except Exception:
                    pass
                raise HubError(f'内置启动 GPU Bridge 失败：{exc}') from None

    def stop(self):
        with self._lock:
            if not self.running:
                return {'stopped': True}
            srv, self.server = self.server, None
            self.bridge = None
            handle, self._lock_handle = self._lock_handle, None
            try:
                srv.shutdown()
                srv.server_close()
            finally:
                if handle:
                    try:
                        handle.close()
                    except Exception:
                        pass
            return {'stopped': True}

    def snapshot(self):
        with self._lock:
            b = self.bridge
        if not b:
            return None
        with b.native.lock:
            plans = [b.native.public_plan(p) for p in sorted(b.native.plans.values(), key=lambda p: p['created_at'], reverse=True)[:20]]
            jobs = [b.native.public_job(j) for j in sorted(b.native.jobs.values(), key=lambda j: j['created_at'], reverse=True)[:30]]
        native = {**b.native.status(local=True), 'plans': plans, 'jobs': jobs}
        return {
            'online': True,
            'mode': 'embedded',
            'port': None,
            'native': native,
            'workflows': b.catalog(),
            'workflows_error': '',
        }

    def action(self, action, payload):
        with self._lock:
            b = self.bridge
        if not b:
            raise HubError('内置 GPU Bridge 未运行。')
        try:
            if action == 'render-capacity':
                return b.native.set_render_capacity(**payload)
            if action == 'project':
                return b.native.manage_project(payload)
            if action == 'stop-vroid':
                return b.native.vroid.stop(**payload)
            if action == 'stop-blender':
                return b.native.stop_blender(**payload)
            if action == 'git':
                if payload.get('operation') in ('branches', 'switch_branch'):
                    return b.native.manage_git_branch(**payload)
                return b.native.project_git(**payload)
            if action == 'blender-cancel':
                return b.native.cancel_blender(**payload)
            if action == 'unity-start':
                return b.native.unity.start(**payload)
            if action == 'unity-stop':
                return b.native.unity.stop(**payload)
            if action == 'setup':
                return b.native.setup_privacy()
            if action == 'import':
                import bridge as bridge_mod
                wf = bridge_mod.validate_workflow(payload['workflow'])
                target = b.root / 'workflows' / (wf['id'] + '.json')
                if target.exists() and payload.get('replace') is not True:
                    raise ValueError('This id already exists. Choose another id or explicitly enable Replace.')
                with b.lock:
                    bridge_mod.atomic_json(target, wf)
                return {'imported': wf['id']}
            raise HubError(f'未知的 GPU 桥接操作：{action}')
        except HubError:
            raise
        except (ValueError, KeyError, TypeError) as exc:
            raise HubError(str(exc)[:500]) from None


def default_gpu_config_path():
    base = Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData/Local')
    return base / 'LocalGpuBridge/config.json'


class LocalHub:
    """Unified control-plane facade for Local GPU Bridge (embedded or external) and Orca Toolkit."""

    def __init__(self, gpu_port=18773, toolkit_port=18774, host='127.0.0.1', gpu_config_path=None):
        self.embedded_gpu = EmbeddedGpuRuntime(gpu_config_path)
        self.gpu = LoopbackClient(
            name='Local GPU Bridge',
            port=gpu_port,
            token_header='X-Admin-Token',
            token_patterns=(r"const token='([a-f0-9]{64})'", r"nonce-([a-f0-9]{64})", r'nonce="([a-f0-9]{64})"'),
            get_routes=GPU_GET_ROUTES,
            post_routes=GPU_POST_ROUTES,
            host=host,
            timeout=65,
        )
        self.toolkit = LoopbackClient(
            name='Orca Toolkit',
            port=toolkit_port,
            token_header='X-Toolkit-Token',
            token_patterns=(r'nonce="([a-f0-9]{64})"', r"const token='([a-f0-9]{64})'", r"nonce-([a-f0-9]{64})"),
            get_routes=TOOLKIT_GET_ROUTES,
            post_routes=TOOLKIT_POST_ROUTES,
            host=host,
            timeout=65,
        )

    def gpu_snapshot(self):
        if self.embedded_gpu.running:
            return self.embedded_gpu.snapshot()
        try:
            native = self.gpu.request('/api/native', timeout=15)
        except HubError as exc:
            return {
                'online': False,
                'mode': 'stopped',
                'port': None,
                'config_exists': self.embedded_gpu.config_path.is_file(),
                'error': str(exc),
            }
        workflows = []
        workflows_error = ''
        try:
            workflows = self.gpu.request('/api/workflows', timeout=10).get('workflows', [])
        except HubError as exc:
            workflows_error = str(exc)
        return {
            'online': True,
            'mode': 'external',
            'port': self.gpu.port,
            'native': native,
            'workflows': workflows,
            'workflows_error': workflows_error,
        }

    def gpu_action(self, action, payload=None):
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise HubError('请求参数必须是 JSON 对象。')
        if action == 'embedded-start':
            return self.embedded_gpu.start(payload.get('config_path'))
        if action == 'embedded-stop':
            return self.embedded_gpu.stop()
        if self.embedded_gpu.running:
            return self.embedded_gpu.action(action, payload)
        route = GPU_ACTIONS.get(action)
        if not route:
            raise HubError(f'未知的 GPU 桥接操作：{action}')
        return self.gpu.request(route, body=payload)

    def toolkit_snapshot(self, include_accounts=True, include_downloads=True, include_deploy=False):
        try:
            status = self.toolkit.request('/api/status', timeout=8)
        except HubError as exc:
            return {'online': False, 'port': self.toolkit.port, 'error': str(exc)}
        result = {
            'online': True,
            'port': self.toolkit.port,
            'status': status,
            'accounts': None,
            'accounts_error': '',
            'downloads': None,
            'downloads_error': '',
            'deploy': None,
            'deploy_error': '',
        }
        modules = status.get('modules') or {}
        if include_accounts and (modules.get('accounts') or {}).get('enabled'):
            try:
                result['accounts'] = self.toolkit.request('/api/accounts', timeout=15)
            except HubError as exc:
                result['accounts_error'] = str(exc)
        if include_downloads and (modules.get('downloads') or {}).get('enabled'):
            try:
                result['downloads'] = self.toolkit.request('/api/downloads/jobs', timeout=10)
            except HubError as exc:
                result['downloads_error'] = str(exc)
        if include_deploy:
            try:
                result['deploy'] = self.toolkit.request('/api/deploy/state', timeout=15)
            except HubError as exc:
                result['deploy_error'] = str(exc)
        return result

    def toolkit_action(self, action, payload=None):
        route = TOOLKIT_ACTIONS.get(action)
        if not route:
            raise HubError(f'未知的 Orca 套件操作：{action}')
        if payload is None:
            payload = {}
        if not isinstance(payload, dict):
            raise HubError('请求参数必须是 JSON 对象。')
        return self.toolkit.request(route, body=payload)

    def probe_vps_sync(self, body):
        import tailnet
        from transport import probe
        peer = tailnet.address(body['peer'])
        own, peers = tailnet.status()
        ssh_user = body.get('ssh_user', '')
        worker = body.get('worker', '')
        port = body.get('port', 22)
        if peer == own or peer not in peers or type(port) is not int or not 1 <= port <= 65535:
            raise HubError('请选择同一 Tailscale 私网中的 Linux VPS 节点与有效 SSH 端口。')
        if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', ssh_user) or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', worker):
            raise HubError('SSH 登录账号与 VPS 运行账号格式无效。')
        if worker == 'root':
            raise HubError('VPS 运行账号不能为 root。')
        plan = {'host': peer, 'ssh_port': port, 'ssh_user': ssh_user}
        self._sync_approved = None
        fp = probe(plan)['fingerprint']
        self._sync_approved = (plan, worker, fp, time.monotonic())
        return {'fingerprint': fp}

    def sync_vps_client(self, body, gpu_root, gateway_root):
        import tailnet
        from transport import SSH
        peer = tailnet.address(body['peer'])
        own, peers = tailnet.status()
        ssh_user = body.get('ssh_user', '')
        worker = body.get('worker', '')
        port = body.get('port', 22)
        if peer == own or peer not in peers or type(port) is not int or not 1 <= port <= 65535:
            raise HubError('请选择同一 Tailscale 私网中的 Linux VPS 节点与有效 SSH 端口。')
        if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', ssh_user) or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', worker) or worker == 'root':
            raise HubError('SSH 登录账号与 VPS 运行账号格式无效。')
        plan = {'host': peer, 'ssh_port': port, 'ssh_user': ssh_user}
        known = getattr(self, '_sync_approved', None)
        self._sync_approved = None
        if (not known or known[:3] != (plan, worker, body.get('fingerprint'))
                or time.monotonic() - known[3] > 600 or body.get('confirmed') is not True):
            raise HubError('请先读取并确认 SSH 主机指纹后再执行同步。')

        sync_gpu = body.get('sync_gpu', True) is True
        sync_relay = body.get('sync_relay', True) is True
        files, bundle_sha = collect_gpu_plugin_bundle(Path(gpu_root)) if sync_gpu else ({}, '')
        relay_files = collect_relay_bundle(Path(gateway_root), Path(gpu_root)) if sync_relay else {}
        if not files and not relay_files:
            raise HubError('未找到可同步的本地 MCP 客户端源码。')

        package = {
            'worker': worker,
            'gpu_files': files,
            'bundle_sha256': bundle_sha,
            'relay_files': relay_files,
        }
        connection = SSH(plan, known[2], password=body.get('password'), key_file=body.get('key') or None,
                         key_passphrase=body.get('passphrase'))
        try:
            cmd = "/usr/bin/python3 -I -c 'import sys,json,base64;d=json.load(sys.stdin);exec(base64.b64decode(d.pop(\"program\")));main(d)'"
            channel = connection.client.get_transport().open_session(timeout=15)
            channel.settimeout(300)
            channel.exec_command(cmd)
            payload = json.dumps({**package, 'program': base64.b64encode(REMOTE_SYNC_SCRIPT.encode('utf-8')).decode('ascii')},
                                 ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            channel.sendall(payload)
            channel.shutdown_write()
            with channel.makefile('rb') as output:
                raw = output.read(65536).decode('utf-8', errors='replace').strip()
            code = channel.recv_exit_status()
            try:
                result = json.loads(raw.splitlines()[-1]) if raw else {}
            except ValueError:
                result = {'error': 'VPS 同步返回格式无效，请检查账号权限与 Python 3 环境。'}
            if code != 0 or result.get('error'):
                raise HubError(result.get('error') or '同步到 VPS 客户端失败，请检查账号权限。')
            return result
        finally:
            connection.close()


def collect_gpu_plugin_bundle(gpu_root):
    """Collect reviewed GPU MCP plugin files from the local server without secrets."""
    root = Path(gpu_root)
    files = {}
    hasher = hashlib.sha256()
    for sub in ('plugin', '.claude-plugin'):
        folder = root / sub
        if not folder.is_dir():
            continue
        for item in sorted(folder.rglob('*')):
            if not item.is_file() or '__pycache__' in item.parts or item.suffix == '.pyc':
                continue
            rel = item.relative_to(root).as_posix()
            data = item.read_bytes()
            files[rel] = base64.b64encode(data).decode('ascii')
            hasher.update(rel.encode('utf-8') + b'\0' + data + b'\0')
    return files, hasher.hexdigest()[:16] if files else ''


def collect_relay_bundle(gateway_root, gpu_root):
    """Collect Harbor relay adapter files for optional server-to-client sync."""
    gw = Path(gateway_root)
    gpu = Path(gpu_root)
    mapping = {
        'relay.py': gw / 'relay.py',
        'client_update.py': gw / 'client_update.py',
        'tailnet.py': gpu / 'plugin' / 'tailnet.py',
    }
    files = {}
    for name, path in mapping.items():
        if path.is_file():
            files[name] = base64.b64encode(path.read_bytes()).decode('ascii')
    return files


REMOTE_SYNC_SCRIPT = r'''
import base64, json, os, pwd, shutil, subprocess, tempfile
from pathlib import Path

def safe_rel(rel):
    parts = Path(rel).parts
    if not parts or rel.startswith('/') or '\\' in rel or any(p in ('', '.', '..') for p in parts):
        raise ValueError('unsafe path')
    return parts

def atomic_write(target, data, uid, gid, mode):
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as f:
        f.write(data)
        tmp = Path(f.name)
    os.chmod(tmp, mode)
    if os.geteuid() == 0:
        os.chown(tmp, uid, gid)
    os.replace(tmp, target)

def ensure_dir(folder, uid, gid):
    folder.mkdir(parents=True, exist_ok=True)
    if os.geteuid() == 0:
        for p in [folder, *folder.parents]:
            if str(p) == str(Path(pwd.getpwuid(uid).pw_dir)):
                break
            try:
                if p.stat().st_uid == 0:
                    os.chown(p, uid, gid)
            except OSError:
                break

def run_as(worker, home, args, extra_env=None):
    env = {'HOME': str(home), 'PATH': f'{home}/.local/bin:/usr/local/bin:/usr/bin:/bin', 'LC_ALL': 'C'}
    if extra_env:
        env.update(extra_env)
    if os.geteuid() == 0:
        cmd = ['runuser', '-u', worker, '--', '/usr/bin/env', *[f'{k}={v}' for k, v in env.items()], *args]
        return subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90)
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90, env=env)

def main(data):
    try:
        worker = data['worker']
        user = pwd.getpwnam(worker)
        uid, gid, home = user.pw_uid, user.pw_gid, Path(user.pw_dir)
        if os.geteuid() != 0 and os.geteuid() != uid:
            raise PermissionError('当前 SSH 账号不是 root，也与目标运行账号不一致。')

        gpu_files = data.get('gpu_files') or {}
        targets = []
        if gpu_files:
            candidates = [
                home / '.local/share/local-gpu-bridge-marketplace',
                home / '.local/share/orca-tools/local-gpu-marketplace',
            ]
            existing = [c for c in candidates if c.is_dir()]
            chosen = existing or [candidates[1]]
            written = 0
            for root in chosen:
                ensure_dir(root, uid, gid)
                for rel, b64 in gpu_files.items():
                    parts = safe_rel(rel)
                    dest = root.joinpath(*parts)
                    ensure_dir(dest.parent, uid, gid)
                    atomic_write(dest, base64.b64decode(b64), uid, gid, 0o644)
                    written += 1
                targets.append(str(root))
        else:
            written = 0

        relay_updated = False
        relay_files = data.get('relay_files') or {}
        relay_dir = Path('/opt/private-mcp') / worker
        if relay_files and os.geteuid() == 0 and relay_dir.is_dir() and not relay_dir.is_symlink():
            for name, b64 in relay_files.items():
                if name in ('relay.py', 'client_update.py', 'tailnet.py'):
                    atomic_write(relay_dir / name, base64.b64decode(b64), 0, 0, 0o644)
            relay_updated = True

        profiles_updated = []
        profiles_failed = []
        if gpu_files:
            claude_bin = None
            for cand in (home / '.local/bin/claude', Path('/usr/local/bin/claude'), Path('/usr/bin/claude')):
                if cand.is_file():
                    claude_bin = str(cand)
                    break
            if claude_bin:
                profiles = [('default', None)]
                prof_root = home / '.config/orca/claude-profiles'
                if prof_root.is_dir():
                    for p in sorted(prof_root.iterdir()):
                        h = p / 'home'
                        if h.is_dir():
                            profiles.append((p.name, str(h)))
                for label, cfg_dir in profiles:
                    extra = {'CLAUDE_CONFIG_DIR': cfg_dir} if cfg_dir else None
                    res = run_as(worker, home, [claude_bin, 'plugin', 'update', 'local-gpu@local-gpu-tools'], extra)
                    if res.returncode == 0 or 'already' in (res.stdout + res.stderr).lower():
                        profiles_updated.append(label)
                    else:
                        profiles_failed.append(label)

        print(json.dumps({
            'ok': True,
            'worker': worker,
            'targets': targets,
            'files_written': written,
            'bundle_sha256': data.get('bundle_sha256', ''),
            'relay_updated': relay_updated,
            'profiles_updated': profiles_updated,
            'profiles_failed': profiles_failed,
            'note': '已同步最新 MCP 文件到 VPS。正在运行的 Claude 会话可执行 /reload-plugins 或重连 MCP 立即生效。',
        }, ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({'error': str(exc)[:400]}, ensure_ascii=False))
'''

