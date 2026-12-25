"""Pure-service configuration management (zero host project code registration)."""
import copy
import ipaddress
import json
import os
import pathlib
import re
import secrets
import threading

from gpu_mcp import ALL_MODULES
from gpu_mcp.fingerprint import generate_random_persona, validate_device_profile

SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')


def default_base_dir():
    if os.name == 'nt':
        local = pathlib.Path(os.environ.get('LOCALAPPDATA') or (pathlib.Path.home() / 'AppData/Local'))
        return local / 'GpuMcp'
    return pathlib.Path.home() / '.config/gpu-mcp'


def default_config_path():
    return default_base_dir() / 'config.json'


def legacy_v1_config_path():
    if os.name == 'nt':
        local = pathlib.Path(os.environ.get('LOCALAPPDATA') or (pathlib.Path.home() / 'AppData/Local'))
        return local / 'LocalGpuBridge/config.json'
    return pathlib.Path.home() / '.local/share/local-gpu-bridge/config.json'


def atomic_write_json(path, payload):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.' + secrets.token_hex(6) + '.tmp')
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding='utf-8')
    os.replace(tmp, path)


def is_private_ipv4(value):
    if not isinstance(value, str):
        return False
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local or str(addr) == '255.255.255.255':
        return False
    return addr.is_private or addr in ipaddress.IPv4Network('100.64.0.0/10')


ENGINE_PATH_KEYS = (
    'godot_executable', 'blender_executable', 'unity_executable',
    'unity_cli_executable', 'unreal_executable',
    'vroid_executable', 'sandbox_python',
)


def _norm_local_path(val):
    if not isinstance(val, str) or not val.strip():
        return ''
    return os.path.normpath(val.strip())


def _normalize_engines(eng):
    for key in ENGINE_PATH_KEYS:
        if key in eng and isinstance(eng[key], str) and eng[key].strip():
            eng[key] = _norm_local_path(eng[key])
    if isinstance(eng.get('workflow_dirs'), list):
        eng['workflow_dirs'] = [_norm_local_path(d) for d in eng['workflow_dirs'] if isinstance(d, str) and d.strip()]
    if isinstance(eng.get('comfy_startup'), dict):
        cs = eng['comfy_startup']
        for k in ('root', 'python', 'model_paths_config', 'input_directory', 'output_directory'):
            if isinstance(cs.get(k), str) and cs[k].strip():
                cs[k] = _norm_local_path(cs[k])
    return eng


def default_config(data_dir=None):
    base = pathlib.Path(data_dir) if data_dir else (default_base_dir() / 'data')
    return {
        'version': 2,
        'port': 18780,
        'admin_port': 18781,
        'data_dir': str(base),
        'workspace_ttl_days': 14,
        'listeners': [],
        'peers': [],
        'allowed_dirs': [],
        'device_profile': generate_random_persona(gpu_name='NVIDIA GeForce RTX 5090', strategy='spoof', mode='random'),
        'engines': {
            'comfy_url': 'http://127.0.0.1:8188',
            'comfy_startup': {'enabled': False},
            'workflow_dirs': [],
            'godot_executable': '',
            'blender_executable': '',
            'unity_executable': '',
            'unity_cli_executable': '',
            'unreal_executable': '',
            'vroid_executable': '',
            'sandbox_python': '',
            'render_concurrency': None,
            'require_firewall': True,
            'auto_setup_privacy': True,
        },
    }


def import_from_v1(v1_path=None):
    """Read-only migration helper: imports ONLY underlying engine binaries & ComfyUI settings.

    Does NOT import any host project directories or Git/Tripo settings.
    """
    src = pathlib.Path(v1_path) if v1_path else legacy_v1_config_path()
    if not src.is_file():
        raise FileNotFoundError(f'Legacy v1 config not found: {src}')
    old = json.loads(src.read_text(encoding='utf-8-sig'))
    cfg = default_config()
    old_native = old.get('native') or {}

    eng = cfg['engines']
    eng['comfy_url'] = old.get('comfy_url') or 'http://127.0.0.1:8188'
    if isinstance(old.get('comfy_startup'), dict):
        eng['comfy_startup'] = copy.deepcopy(old['comfy_startup'])
    eng['workflow_dirs'] = list(old.get('workflow_dirs') or [])
    for key in (
        'godot_executable', 'blender_executable', 'unity_executable',
        'unity_cli_executable', 'unreal_executable',
        'vroid_executable', 'render_concurrency',
    ):
        if key in old_native and old_native[key] not in (None, ''):
            eng[key] = old_native[key]

    _normalize_engines(eng)
    return cfg


def validate_modules(modules):
    if not isinstance(modules, list):
        raise ValueError('modules must be a list of module names.')
    clean = []
    for item in modules:
        if not isinstance(item, str) or item not in ALL_MODULES:
            raise ValueError(f'Unknown module: {item}')
        if item not in clean:
            clean.append(item)
    return clean


def validate_peer(peer):
    if not isinstance(peer, dict):
        raise ValueError('Peer must be an object.')
    pid = str(peer.get('id') or '').strip()
    if not SLUG_RE.fullmatch(pid):
        raise ValueError('Peer id must be lowercase alphanumeric/hyphen/underscore.')
    peer_ip = str(peer.get('peer_ip') or '').strip()
    listen_ip = str(peer.get('listen_ip') or '').strip()
    if not is_private_ipv4(peer_ip):
        raise ValueError('peer_ip must be a private or Tailscale IPv4 address.')
    if not is_private_ipv4(listen_ip):
        raise ValueError('listen_ip must be a private or Tailscale IPv4 address.')
    if peer_ip == listen_ip:
        raise ValueError('peer_ip and listen_ip must be distinct.')
    net_type = str(peer.get('network_type') or 'private_wg')
    if net_type not in ('tailscale', 'private_wg'):
        raise ValueError('network_type must be "tailscale" or "private_wg".')
    ts_net = ipaddress.IPv4Network('100.64.0.0/10')
    p_in_ts = ipaddress.IPv4Address(peer_ip) in ts_net
    l_in_ts = ipaddress.IPv4Address(listen_ip) in ts_net
    if net_type == 'tailscale':
        if not (p_in_ts and l_in_ts):
            raise ValueError('Tailscale peer and listen_ip must be in 100.64.0.0/10.')
    else:
        # Prevent bypassing Tailscale node verification by labelling 100.64/10 as private_wg.
        if p_in_ts or l_in_ts:
            raise ValueError('Tailscale 100.64.0.0/10 addresses must use network_type="tailscale".')
    token = str(peer.get('token') or '').strip() or secrets.token_hex(32)
    if len(token) < 32:
        raise ValueError('Peer token must be at least 32 characters.')
    allowed_modules = validate_modules(peer.get('allowed_modules', list(ALL_MODULES)))
    return {
        'id': pid,
        'name': str(peer.get('name') or pid)[:100],
        'peer_ip': peer_ip,
        'listen_ip': listen_ip,
        'network_type': net_type,
        'token': token,
        'allowed_modules': allowed_modules,
        'allow_scripts': bool(peer.get('allow_scripts', False)),
        'enabled': bool(peer.get('enabled', True)),
    }


def _is_forbidden_approved_dir(target, *, config_dir=None, data_dir=None):
    resolved = pathlib.Path(target).resolve()
    if len(resolved.parts) <= 1:
        return True
    home = pathlib.Path.home().resolve()
    exact_forbidden = {home, home.parent}
    subtree_forbidden = set()
    if os.name == 'nt':
        for raw in (
            os.environ.get('SYSTEMROOT', r'C:\Windows'),
            os.environ.get('PROGRAMFILES', r'C:\Program Files'),
            os.environ.get('PROGRAMFILES(X86)', r'C:\Program Files (x86)'),
            os.environ.get('PROGRAMDATA', r'C:\ProgramData'),
            str(home / 'AppData'),
            str(home / '.ssh'),
            str(home / '.gnupg'),
            str(home / '.aws'),
            str(home / '.kube'),
        ):
            if raw:
                subtree_forbidden.add(pathlib.Path(raw).resolve())
        if os.environ.get('USERPROFILE'):
            exact_forbidden.add(pathlib.Path(os.environ['USERPROFILE']).resolve())
    else:
        exact_forbidden.add(pathlib.Path('/home'))
        for raw in (
            '/etc', '/usr', '/bin', '/sbin', '/var/run', '/run', '/proc', '/sys', '/dev',
            '/root', '/System', '/Library',
            str(home / '.ssh'), str(home / '.gnupg'), str(home / '.aws'), str(home / '.kube'),
            str(home / 'Library'),
        ):
            subtree_forbidden.add(pathlib.Path(raw).resolve())

    if resolved in exact_forbidden:
        return True
    for sub in subtree_forbidden:
        if resolved == sub or sub in resolved.parents:
            return True
    # Block approving any ancestor or descendant of GPU MCP's own config/data dir.
    for owned in (config_dir, data_dir):
        if not owned:
            continue
        op = pathlib.Path(owned).resolve()
        if resolved == op or op in resolved.parents or resolved in op.parents:
            return True
    return False


def validate_allowed_dir(entry, *, config_dir=None, data_dir=None):
    if not isinstance(entry, dict):
        raise ValueError('Approved directory entry must be an object.')
    did = str(entry.get('id') or '').strip().lower()
    if not SLUG_RE.fullmatch(did) or did == 'default':
        raise ValueError('Approved directory id must be lowercase [a-z0-9_-] and not "default".')
    raw_path = str(entry.get('path') or '').strip()
    if not raw_path:
        raise ValueError('path is required.')
    p = pathlib.Path(raw_path)
    if not p.is_absolute() or not p.is_dir():
        raise ValueError('path must be an existing absolute directory.')
    st = p.lstat()
    if p.is_symlink() or (getattr(st, 'st_file_attributes', 0) & 0x400):
        raise ValueError('Symlinks and reparse points cannot be approved.')
    resolved = p.resolve()
    if _is_forbidden_approved_dir(resolved, config_dir=config_dir, data_dir=data_dir):
        raise ValueError('Refusing to approve drive root, system, home, or GPU MCP internal directory.')
    peers_raw = entry.get('allowed_peers')
    if not isinstance(peers_raw, list) or not peers_raw:
        raise ValueError('allowed_peers must be a non-empty list of peer IDs.')
    clean_peers = []
    for pid in peers_raw:
        if not isinstance(pid, str) or not SLUG_RE.fullmatch(pid):
            raise ValueError(f'Invalid peer id in allowed_peers: {pid}')
        if pid not in clean_peers:
            clean_peers.append(pid)
    return {
        'id': did,
        'name': str(entry.get('name') or did)[:100],
        'path': _norm_local_path(str(resolved)),
        'allowed_peers': clean_peers,
        'read_only': bool(entry.get('read_only', False)),
        'allow_scripts': bool(entry.get('allow_scripts', True)),
        'enabled': bool(entry.get('enabled', True)),
    }


class InstanceLock:
    """Ensure only one v2 server owns a given data directory."""

    def __init__(self, data_dir):
        self.path = pathlib.Path(data_dir) / 'instance.lock'
        self._handle = None

    def acquire(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open('a+b')
        try:
            handle.seek(0, 2)
            if handle.tell() == 0:
                handle.write(b'0')
                handle.flush()
            handle.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            raise RuntimeError('GPU MCP v2 server is already running for this data directory.') from None
        self._handle = handle
        return self

    def release(self):
        if self._handle is not None:
            try:
                self._handle.close()
            finally:
                self._handle = None


class ConfigStore:
    """Thread-safe configuration holder with atomic disk persistence."""

    def __init__(self, path=None):
        self.path = pathlib.Path(path) if path else default_config_path()
        self.lock = threading.RLock()
        self.data = self._load()

    def _load(self):
        if self.path.is_file():
            raw = json.loads(self.path.read_text(encoding='utf-8-sig'))
            cfg = default_config(raw.get('data_dir'))
            cfg.update({k: v for k, v in raw.items() if k not in ('engines', 'projects')})
            if isinstance(raw.get('engines'), dict):
                allowed_eng = set(cfg['engines'].keys())
                cfg['engines'].update({k: v for k, v in raw['engines'].items() if k in allowed_eng})
            # Gracefully migrate legacy peer fields (drop removed pytest/allow_tests).
            for p in cfg.get('peers') or []:
                if isinstance(p, dict):
                    p.pop('allow_tests', None)
                    if isinstance(p.get('allowed_modules'), list):
                        mods = [m if m != 'pytest' else 'sandbox' for m in p['allowed_modules']]
                        p['allowed_modules'] = [m for i, m in enumerate(mods) if m in ALL_MODULES and m not in mods[:i]]
            if not isinstance(cfg.get('allowed_dirs'), list):
                cfg['allowed_dirs'] = []
            try:
                cfg['device_profile'] = validate_device_profile(
                    raw.get('device_profile') if isinstance(raw.get('device_profile'), dict) else cfg['device_profile'],
                    fallback=cfg['device_profile'],
                )
            except ValueError:
                cfg['device_profile'] = generate_random_persona(gpu_name='NVIDIA GeForce RTX 5090', strategy='spoof', mode='random')
            _normalize_engines(cfg['engines'])
            return cfg
        cfg = default_config()
        atomic_write_json(self.path, cfg)
        return cfg

    def save(self):
        with self.lock:
            atomic_write_json(self.path, self.data)

    @property
    def data_dir(self):
        d = pathlib.Path(self.data['data_dir'])
        d.mkdir(parents=True, exist_ok=True)
        return d

    def active_listen_ips(self):
        """Derive active bind IPs strictly from enabled peers (deleting/disabling releases socket)."""
        with self.lock:
            ips = []
            for p in self.data.get('peers') or []:
                ip = p.get('listen_ip', '')
                if p.get('enabled', True) and is_private_ipv4(ip) and ip not in ips:
                    ips.append(ip)
            return ips

    def upsert_peer(self, payload):
        peer = validate_peer(payload)
        with self.lock:
            peers = self.data.setdefault('peers', [])
            peers[:] = [p for p in peers if p.get('id') != peer['id']]
            peers.append(peer)
            self.data['listeners'] = self.active_listen_ips()
            self.save()
        return peer

    def delete_peer(self, peer_id):
        with self.lock:
            peers = self.data.setdefault('peers', [])
            before = len(peers)
            peers[:] = [p for p in peers if p.get('id') != peer_id]
            if len(peers) == before:
                raise ValueError('Unknown peer id.')
            self.data['listeners'] = self.active_listen_ips()
            self.save()
        return {'deleted': peer_id}

    def upsert_allowed_dir(self, payload):
        entry = validate_allowed_dir(payload, config_dir=self.path.parent, data_dir=self.data_dir)
        new_p = pathlib.Path(entry['path']).resolve()
        old_path = None
        with self.lock:
            dirs = self.data.setdefault('allowed_dirs', [])
            for existing in dirs:
                if existing.get('id') == entry['id']:
                    old_path = existing.get('path')
                    continue
                ep = pathlib.Path(existing.get('path', '')).resolve()
                if new_p == ep or new_p in ep.parents or ep in new_p.parents:
                    raise ValueError(f'Path overlaps with existing approved directory "{existing.get("id")}".')
            dirs[:] = [d for d in dirs if d.get('id') != entry['id']]
            dirs.append(entry)
            self.save()
        if old_path and pathlib.Path(old_path).resolve() != new_p:
            from gpu_mcp.sandbox import cleanup_workspace_sandbox
            cleanup_workspace_sandbox(old_path)
        return entry

    def delete_allowed_dir(self, dir_id):
        with self.lock:
            dirs = self.data.setdefault('allowed_dirs', [])
            removed = next((d for d in dirs if d.get('id') == dir_id), None)
            if not removed:
                raise ValueError('Unknown approved directory id.')
            dirs[:] = [d for d in dirs if d.get('id') != dir_id]
            self.save()
        return removed

    def update_engines(self, patch):
        if not isinstance(patch, dict):
            raise ValueError('Engine config patch must be an object.')
        allowed = set(default_config()['engines'].keys())
        unknown = set(patch) - allowed
        if unknown:
            raise ValueError('Unknown engine config fields: ' + ', '.join(sorted(unknown)))
        with self.lock:
            eng = self.data.setdefault('engines', {})
            eng.update(patch)
            _normalize_engines(eng)
            self.save()
            return copy.deepcopy(eng)

    def update_device_profile(self, payload):
        with self.lock:
            cur = self.data.get('device_profile')
            validated = validate_device_profile(payload, fallback=cur)
            self.data['device_profile'] = validated
            self.save()
            return copy.deepcopy(validated)

    def randomize_device_profile(self, *, gpu_name=None, strategy=None):
        with self.lock:
            cur = self.data.get('device_profile') or {}
            eff_strategy = strategy or cur.get('strategy') or 'spoof'
            prof = generate_random_persona(gpu_name=gpu_name, strategy=eff_strategy, mode='random')
            self.data['device_profile'] = prof
            self.save()
            return copy.deepcopy(prof)
