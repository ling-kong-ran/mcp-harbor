#!/usr/bin/env python3
"""Cross-platform GPU MCP v2 Client (stdlib-only, works on both Win11 VM and Linux VPS).

Two usage modes:
  1. Stdio MCP Proxy (default):
     Wraps the host's scoped Streamable HTTP `/mcp` endpoint and adds zero-base64 local
     filesystem tools (`workspace_push`, `artifact_pull`, `workspace_pull_file`, `comfy_upload_file`).
  2. Standalone CLI:
     `sync`, `pull`, `pull-file`, `upload-comfy`, `health`
"""
import argparse
from datetime import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import re
import socket
import struct
import sys
import urllib.parse
import uuid

TAILSCALE_NET = ipaddress.IPv4Network('100.64.0.0/10')
CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB chunks for resumable blob uploads
MAX_SYNC_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB per file (matches server limit)
RESERVED_WIN_RE = re.compile(r'^(con|nul|prn|aux|com[1-9]|lpt[1-9])(\.|$)', re.I)

SKIP_DIRS = frozenset({
    '.git', '.svn', '.godot', 'node_modules', '__pycache__', '.venv', 'venv',
    '.m2', '.cargo-cache', '.gomodcache', '.yarn',
    '.ssh', '.aws', '.kube', '.gnupg', '.codex', '.claude', '.agent_bridge',
    'library', 'temp', 'logs', 'usersettings',
    'intermediate', 'saved', 'binaries', 'deriveddatacache',
})
SKIP_SUFFIX = frozenset({
    '.exe', '.dll', '.pyd', '.so', '.dylib', '.drv', '.sys', '.ocx', '.cpl', '.msi',
    '.bat', '.cmd', '.vbs', '.com', '.scr',
    '.jar', '.war', '.ear', '.class', '.phar',
    '.lnk', '.pem', '.key', '.pfx', '.p12', '.log',
})
SKIP_NAMES = frozenset({
    'credentials.json', 'secrets.json',
    'id_rsa', 'id_ed25519', 'id_ecdsa',
    '.netrc', '.npmrc', '.pypirc', '.git-credentials', '.last-used',
    '.lfsconfig', '.gitmodules',
    '.yarnrc', '.yarnrc.yml', 'pnpm-workspace.yaml',
    '.pnpmfile.cjs', 'pnpmfile.cjs', '.pnpmfile.js', 'pnpmfile.js', '.pnpmfile.mjs', 'pnpmfile.mjs',
    'pip.conf', 'pip.ini',
})


def _sha256_file(path):
    h = hashlib.sha256()
    with path.open('rb') as fp:
        for chunk in iter(lambda: fp.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _receiver_receipt(target, size, digest):
    """Stamp downloaded file with receiver local wall-clock time (never leaks host TZ)."""
    now = datetime.now().astimezone()
    ts = now.timestamp()
    os.utime(target, (ts, ts))
    return {
        'path': str(target),
        'bytes': size,
        'sha256': digest,
        'saved_at': now.isoformat(),
    }


def _safe_filename(name, fallback='output.bin'):
    base = pathlib.PurePosixPath(str(name or '').replace('\\', '/')).name
    clean = re.sub(r'[\x00-\x1f\x7f<>:"/\\|?*]', '_', base).lstrip('.').rstrip('. ')[:150]
    if not clean or RESERVED_WIN_RE.match(clean):
        return fallback
    return clean


def _unique_write(dest_dir, filename, temp_file):
    dest_dir.mkdir(parents=True, exist_ok=True)
    stem = pathlib.Path(filename).stem
    suffix = pathlib.Path(filename).suffix
    for idx in range(10000):
        cand = dest_dir / (filename if idx == 0 else f'{stem}-{idx}{suffix}')
        if not cand.exists():
            os.replace(temp_file, cand)
            return cand
    raise ValueError('No unused filename available in destination_dir.')


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port, timeout=120, bind_tailscale=False):
        super().__init__(host, port, timeout=timeout)
        self._bind_tailscale = bind_tailscale

    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            if self._bind_tailscale and sys.platform == 'linux':
                try:
                    sock.setsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_BINDTODEVICE', 25), b'tailscale0\0')
                except PermissionError:
                    import fcntl
                    try:
                        ifreq = fcntl.ioctl(sock.fileno(), 0x8915, struct.pack('256s', b'tailscale0'))
                        ts_ip = socket.inet_ntoa(ifreq[20:24])
                    except OSError as exc:
                        raise PermissionError('Cannot query tailscale0 IPv4 address for fail-closed binding.') from exc
                    if ipaddress.IPv4Address(ts_ip) not in TAILSCALE_NET:
                        raise PermissionError('tailscale0 interface does not have a valid Tailscale address.')
                    sock.bind((ts_ip, 0))
            sock.connect((self.host, self.port))
            self.sock = sock
        except BaseException:
            sock.close()
            raise


class GpuMcpClient:
    """Direct private-network HTTP client for GPU MCP v2 (never routes via HTTP_PROXY)."""

    def __init__(self, base_url, token, *, modules=None, workspace=None, project=None, mode=None, enforce_linux_tailnet=True):
        parsed = urllib.parse.urlsplit(base_url.strip())
        if parsed.scheme != 'http' or not parsed.hostname or '@' in parsed.netloc:
            raise ValueError('URL must be a literal private HTTP endpoint (e.g. http://<HOST_PRIVATE_IP>:18780).')
        addr = ipaddress.IPv4Address(parsed.hostname)
        if not (addr.is_private or addr in TAILSCALE_NET or addr.is_loopback):
            raise ValueError('Refusing to send GPU MCP credentials to a public IP address.')
        if not isinstance(token, str) or len(token) < 32:
            raise ValueError('Bearer token must be at least 32 characters.')

        self.host = str(addr)
        self.port = parsed.port or 18780
        self.token = token
        self.is_tailscale = addr in TAILSCALE_NET
        self.enforce_linux_tailnet = bool(enforce_linux_tailnet and self.is_tailscale and sys.platform == 'linux')

        # Build scoped /mcp path
        qs = urllib.parse.parse_qs(parsed.query)
        eff_ws = workspace or project or (qs.get('workspace') or qs.get('project') or [None])[0] or 'default'
        eff_modules = modules or (qs.get('modules') or [None])[0]
        eff_mode = mode or (qs.get('mode') or [None])[0] or 'compact'
        q_pairs = []
        if eff_ws and eff_ws != 'default':
            q_pairs.append(('workspace', eff_ws))
        if eff_modules:
            q_pairs.append(('modules', eff_modules))
        if eff_mode != 'compact':
            q_pairs.append(('mode', eff_mode))
        self.default_workspace = eff_ws
        self.bound_project = eff_ws  # backwards-compatible alias
        self.mode = eff_mode
        self.mcp_path = '/mcp' + (('?' + urllib.parse.urlencode(q_pairs)) if q_pairs else '')
        self.session_id = None

    def _privacy_check(self):
        if not self.enforce_linux_tailnet:
            return
        if os.geteuid() == 0 or (set(os.getgroups()) - {os.getgid()}):
            raise PermissionError('Linux Tailscale client requires an unprivileged user without supplementary groups.')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            try:
                sock.connect('/run/tailscale/tailscaled.sock')
            except PermissionError:
                return
            except OSError:
                raise PermissionError('Could not verify /run/tailscale/tailscaled.sock isolation.') from None
            raise PermissionError('This Linux user can access tailscaled.sock; restrict ACL before connecting.')

    def _conn(self, timeout=120):
        self._privacy_check()
        return _PinnedHTTPConnection(self.host, self.port, timeout=timeout, bind_tailscale=self.enforce_linux_tailnet)

    def _json_request(self, method, route, body=None, *, timeout=180, extra_headers=None):
        conn = self._conn(timeout=timeout)
        headers = {'Authorization': 'Bearer ' + self.token}
        if extra_headers:
            headers.update(extra_headers)
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            headers['Content-Type'] = 'application/json'
        try:
            conn.request(method, route, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(32 * 1024 * 1024 + 1)
            if len(raw) > 32 * 1024 * 1024:
                raise ValueError('Server response exceeded 32 MB.')
            sess = resp.getheader('Mcp-Session-Id')
            if sess:
                self.session_id = sess
            if resp.status == 202 or not raw.strip():
                return resp.status, None
            payload = json.loads(raw)
            if resp.status >= 400:
                msg = payload.get('error', f'HTTP {resp.status}') if isinstance(payload, dict) else f'HTTP {resp.status}'
                raise ValueError(str(msg))
            return resp.status, payload
        finally:
            conn.close()

    def health(self):
        _, data = self._json_request('GET', '/api/v2/health', timeout=15)
        return data

    def mcp_rpc(self, message, *, timeout=300):
        hdrs = {}
        if self.session_id:
            hdrs['Mcp-Session-Id'] = self.session_id
        _, reply = self._json_request('POST', self.mcp_path, message, timeout=timeout, extra_headers=hdrs)
        return reply

    def scan_local_dir(self, local_dir):
        root = pathlib.Path(local_dir).resolve()
        if not root.is_dir():
            raise ValueError(f'Local directory does not exist: {local_dir}')
        manifest = []
        hash_to_file = {}
        skipped = 0
        for cur_str, dirs, files in os.walk(root, followlinks=False):
            cur = pathlib.Path(cur_str)
            dirs[:] = [
                d for d in sorted(dirs)
                if d.lower() not in SKIP_DIRS
                and not d.lower().startswith('.env')
                and not d.endswith(('.', ' '))
                and not RESERVED_WIN_RE.match(d)
                and not (cur / d).is_symlink()
            ]
            for name in sorted(files):
                low = name.lower()
                fp = cur / name
                if (low in SKIP_NAMES or low in SKIP_DIRS or low.startswith('.env')
                        or name.endswith(('.', ' '))
                        or RESERVED_WIN_RE.match(name)
                        or fp.is_symlink()
                        or fp.suffix.lower() in SKIP_SUFFIX
                        or '.so.' in low):
                    skipped += 1
                    continue
                size = fp.stat().st_size
                if size > MAX_SYNC_FILE_BYTES:
                    skipped += 1
                    continue
                rel = fp.relative_to(root).as_posix()
                digest = _sha256_file(fp)
                manifest.append({'path': rel, 'sha256': digest, 'bytes': size})
                hash_to_file[digest] = (fp, size)
        self._last_skipped_files = skipped
        return manifest, hash_to_file

    def sync_dir(self, local_dir, workspace_id=None, *, delete_missing=False):
        wid = workspace_id or self.default_workspace or 'default'
        manifest, hash_to_file = self.scan_local_dir(local_dir)
        skipped_files = getattr(self, '_last_skipped_files', 0)
        _, plan = self._json_request('POST', '/api/v2/sync/plan', {
            'workspace_id': wid,
            'files': manifest,
            'delete_missing': bool(delete_missing),
        }, timeout=120)

        uploaded_bytes = 0
        missing = plan.get('missing_blobs', [])
        for sha in missing:
            fp, total = hash_to_file[sha]
            offset = 0
            done = False
            with fp.open('rb') as src:
                while True:
                    chunk = src.read(CHUNK_SIZE)
                    if not chunk and total > 0:
                        break
                    conn = self._conn(timeout=300)
                    try:
                        conn.request(
                            'PUT',
                            f'/api/v2/sync/blob/{sha}',
                            body=chunk,
                            headers={
                                'Authorization': 'Bearer ' + self.token,
                                'Content-Type': 'application/octet-stream',
                                'Content-Length': str(len(chunk)),
                                'X-Blob-Offset': str(offset),
                                'X-Blob-Total': str(total),
                                'X-Plan-Id': plan['plan_id'],
                            },
                        )
                        resp = conn.getresponse()
                        body = json.loads(resp.read(65536))
                        if resp.status >= 400:
                            raise ValueError(body.get('error', f'Blob upload failed (HTTP {resp.status})'))
                    finally:
                        conn.close()
                    uploaded_bytes += len(chunk)
                    expected_next = offset + len(chunk)
                    if body.get('complete') is True:
                        done = True
                        break
                    if body.get('offset') != expected_next:
                        raise ValueError('Blob upload offset mismatch on server; retry sync.')
                    offset = expected_next
                    if offset >= total:
                        break
            if not done:
                raise ValueError('Blob upload did not complete on server; retry sync.')

        _, committed = self._json_request('POST', '/api/v2/sync/commit', {'plan_id': plan['plan_id']}, timeout=180)
        return {
            **committed,
            'blobs_uploaded': len(missing),
            'bytes_uploaded': uploaded_bytes,
            'total_scanned': len(manifest),
            'skipped_files': skipped_files,
        }

    def _download_stream(self, route, destination_dir, fallback_name='output.bin'):
        dest = pathlib.Path(destination_dir)
        if not dest.is_absolute():
            raise ValueError('destination_dir must be an absolute path.')
        dest.mkdir(parents=True, exist_ok=True)
        temp = dest / ('.' + uuid.uuid4().hex + '.part')
        conn = self._conn(timeout=300)
        try:
            conn.request('GET', route, headers={'Authorization': 'Bearer ' + self.token})
            resp = conn.getresponse()
            if resp.status != 200:
                raw = resp.read(8192)
                try:
                    err = json.loads(raw).get('error', f'HTTP {resp.status}')
                except ValueError:
                    err = f'HTTP {resp.status}'
                raise ValueError(err)
            expected_len = int(resp.getheader('Content-Length') or '-1')
            expected_sha = (resp.getheader('X-Content-Sha256') or '').lower()
            raw_utf8 = resp.getheader('X-Filename-Utf8')
            raw_name = urllib.parse.unquote(raw_utf8) if raw_utf8 else (resp.getheader('X-Filename') or fallback_name)
            fname = _safe_filename(raw_name, fallback_name)
            digest = hashlib.sha256()
            size = 0
            with temp.open('wb') as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    size += len(chunk)
                    out.write(chunk)
                    digest.update(chunk)
                out.flush()
                os.fsync(out.fileno())
            if expected_len >= 0 and size != expected_len:
                raise ValueError('Downloaded file was truncated.')
            actual_sha = digest.hexdigest()
            if expected_sha and actual_sha != expected_sha:
                raise ValueError('Downloaded file SHA-256 verification failed.')
            final = _unique_write(dest, fname, temp)
            return _receiver_receipt(final, size, actual_sha)
        finally:
            conn.close()
            temp.unlink(missing_ok=True)

    def pull_artifact(self, artifact_id, destination_dir):
        if not re.fullmatch(r'[a-f0-9]{32}', str(artifact_id or '')):
            raise ValueError('Invalid artifact_id.')
        return self._download_stream(f'/api/v2/artifacts/{artifact_id}', destination_dir, f'{artifact_id[:8]}.bin')

    def pull_workspace_file(self, rel_path, destination_dir, workspace_id=None):
        wid = workspace_id or self.default_workspace or 'default'
        route = f'/api/v2/workspace/{urllib.parse.quote(wid, safe="")}/file?' + urllib.parse.urlencode({'path': rel_path})
        return self._download_stream(route, destination_dir, pathlib.PurePosixPath(rel_path).name)

    def upload_comfy_file(self, local_path):
        fp = pathlib.Path(local_path)
        if not fp.is_absolute() or not fp.is_file():
            raise ValueError('local_path must be an existing absolute file path.')
        raw = fp.read_bytes()
        if len(raw) > 64 * 1024 * 1024:
            raise ValueError('File exceeds 64 MB ComfyUI upload limit.')
        route = '/api/v2/comfy/upload?' + urllib.parse.urlencode({'filename': fp.name})
        conn = self._conn(timeout=180)
        try:
            conn.request('POST', route, body=raw, headers={
                'Authorization': 'Bearer ' + self.token,
                'Content-Type': 'application/octet-stream',
                'Content-Length': str(len(raw)),
            })
            resp = conn.getresponse()
            data = json.loads(resp.read(65536))
            if resp.status >= 400:
                raise ValueError(data.get('error', f'Upload failed (HTTP {resp.status})'))
            return data
        finally:
            conn.close()


def _local_tools(client, remote_tools):
    """Add zero-base64 local file transfer tools (1 compact tool in compact mode; flat tools in flat mode)."""
    by_name = {t['name']: t for t in remote_tools if isinstance(t, dict) and 'name' in t}
    if 'gpu_run' in by_name:
        # Compact mode: only ONE local transfer tool keeps total count at 6 tools!
        actions = ['pull_artifact']
        if 'gpu_workspace' in by_name:
            actions += ['push_dir', 'pull_file']
        eng_enum = (
            by_name['gpu_run']
            .get('inputSchema', {})
            .get('properties', {})
            .get('engine', {})
            .get('enum')
        )
        if eng_enum is None or 'comfyui' in eng_enum:
            actions.append('upload_comfy')
        desc_parts = ['pull_artifact (artifact_id, destination_dir)']
        if 'push_dir' in actions:
            desc_parts.insert(0, 'push_dir (local_dir, workspace_id?, delete_missing?)')
            desc_parts.append('pull_file (path, destination_dir, workspace_id?)')
        if 'upload_comfy' in actions:
            desc_parts.append('upload_comfy (local_path)')
        return [{
            'name': 'gpu_transfer',
            'description': 'Zero-base64 local binary transfer: ' + ', '.join(desc_parts) + '.',
            'inputSchema': {
                'type': 'object',
                'properties': {
                    'action': {'type': 'string', 'enum': sorted(set(actions))},
                    'workspace_id': {'type': 'string'},
                    'local_dir': {'type': 'string'},
                    'delete_missing': {'type': 'boolean'},
                    'artifact_id': {'type': 'string'},
                    'path': {'type': 'string'},
                    'destination_dir': {'type': 'string'},
                    'local_path': {'type': 'string'},
                },
                'required': ['action'],
                'additionalProperties': False,
            },
            'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': False},
        }]

    tools = []
    ws_prop = {'workspace_id': {'type': 'string', 'description': f'Ephemeral workspace id (default "{client.default_workspace}").'}}

    if 'artifact_info' in by_name:
        tools.append({
            'name': 'artifact_pull',
            'description': 'Download a completed artifact directly to a local directory with SHA-256 verification and receiver timestamps (zero base64 tokens).',
            'inputSchema': {
                'type': 'object',
                'properties': {'artifact_id': {'type': 'string'}, 'destination_dir': {'type': 'string'}},
                'required': ['artifact_id', 'destination_dir'],
                'additionalProperties': False,
            },
            'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': False},
        })

    if 'workspace_files' in by_name:
        tools.append({
            'name': 'workspace_push',
            'description': 'Incrementally sync a local project folder to the GPU host via SHA-256 deduplicated binary streaming (zero Git, zero base64 tokens).',
            'inputSchema': {
                'type': 'object',
                'properties': {**ws_prop, 'local_dir': {'type': 'string'}, 'delete_missing': {'type': 'boolean'}},
                'required': ['local_dir'],
                'additionalProperties': False,
            },
            'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': False},
        })
        tools.append({
            'name': 'workspace_pull_file',
            'description': 'Download a file (GLB, VRM, blend, PNG, etc.) from a remote workspace to a local directory.',
            'inputSchema': {
                'type': 'object',
                'properties': {**ws_prop, 'path': {'type': 'string'}, 'destination_dir': {'type': 'string'}},
                'required': ['path', 'destination_dir'],
                'additionalProperties': False,
            },
            'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': False},
        })

    if 'comfy_run' in by_name:
        tools.append({
            'name': 'comfy_upload_file',
            'description': 'Stream a local image/audio/3D file (<= 64 MB) directly to ComfyUI input without base64 encoding; returns input reference.',
            'inputSchema': {
                'type': 'object',
                'properties': {'local_path': {'type': 'string'}},
                'required': ['local_path'],
                'additionalProperties': False,
            },
            'annotations': {'readOnlyHint': False, 'destructiveHint': False, 'openWorldHint': False},
        })

    return tools


def _handle_stdio_message(client, msg):
    if not isinstance(msg, dict):
        return {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}}
    ident = msg.get('id')
    method = msg.get('method', '')
    if 'id' not in msg:
        try:
            client.mcp_rpc(msg, timeout=15)
        except Exception:
            pass
        return None
    try:
        if method == 'tools/list':
            reply = client.mcp_rpc(msg, timeout=30)
            if 'result' in reply and isinstance(reply['result'].get('tools'), list):
                rtools = reply['result']['tools']
                merged = sorted(rtools + _local_tools(client, rtools), key=lambda t: t['name'])
                reply['result']['tools'] = merged
            return reply

        if method == 'tools/call':
            params = msg.get('params') or {}
            tname = params.get('name', '')
            targs = params.get('arguments') or {}
            if tname in ('gpu_transfer', 'workspace_push', 'artifact_pull', 'workspace_pull_file', 'comfy_upload_file'):
                try:
                    wid = targs.get('workspace_id') or targs.get('project_id')
                    if tname == 'gpu_transfer':
                        act = targs.get('action')
                        if act == 'push_dir':
                            res = client.sync_dir(targs['local_dir'], wid, delete_missing=bool(targs.get('delete_missing', False)))
                        elif act == 'pull_artifact':
                            res = client.pull_artifact(targs['artifact_id'], targs['destination_dir'])
                        elif act == 'pull_file':
                            res = client.pull_workspace_file(targs['path'], targs['destination_dir'], wid)
                        elif act == 'upload_comfy':
                            res = client.upload_comfy_file(targs['local_path'])
                        else:
                            raise ValueError('action must be push_dir, pull_artifact, pull_file, or upload_comfy.')
                    elif tname == 'workspace_push':
                        res = client.sync_dir(targs['local_dir'], wid, delete_missing=bool(targs.get('delete_missing', False)))
                    elif tname == 'artifact_pull':
                        res = client.pull_artifact(targs['artifact_id'], targs['destination_dir'])
                    elif tname == 'workspace_pull_file':
                        res = client.pull_workspace_file(targs['path'], targs['destination_dir'], wid)
                    else:
                        res = client.upload_comfy_file(targs['local_path'])
                    return {'jsonrpc': '2.0', 'id': ident, 'result': {
                        'content': [{'type': 'text', 'text': json.dumps(res, ensure_ascii=False, separators=(',', ':'))}],
                        'isError': False,
                    }}
                except Exception as exc:
                    return {'jsonrpc': '2.0', 'id': ident, 'result': {
                        'content': [{'type': 'text', 'text': str(exc)[:1000]}],
                        'isError': True,
                    }}
            return client.mcp_rpc(msg, timeout=300)

        return client.mcp_rpc(msg, timeout=60)
    except Exception as exc:
        return {'jsonrpc': '2.0', 'id': ident, 'error': {'code': -32000, 'message': str(exc)[:600]}}


def run_stdio_proxy(client, stdin_stream=None, stdout_stream=None):
    inp = stdin_stream if stdin_stream is not None else sys.stdin.buffer
    out = stdout_stream if stdout_stream is not None else sys.stdout.buffer

    def send(obj):
        out.write((json.dumps(obj, ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8'))
        out.flush()

    for raw in inp:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception as exc:
            send({'jsonrpc': '2.0', 'id': None, 'error': {'code': -32700, 'message': str(exc)[:400]}})
            continue
        if isinstance(msg, list):
            if not msg:
                send({'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid Request'}})
                continue
            replies = []
            for item in msg:
                rep = _handle_stdio_message(client, item)
                if rep is not None:
                    replies.append(rep)
            if replies:
                send(replies)
            continue
        rep = _handle_stdio_message(client, msg)
        if rep is not None:
            send(rep)


def _load_connection(args):
    cfg = {}
    if args.config:
        cfg = json.loads(pathlib.Path(args.config).read_text(encoding='utf-8-sig'))
    url = args.url or os.environ.get('GPU_MCP_URL') or cfg.get('url')
    token = args.token or os.environ.get('GPU_MCP_TOKEN') or cfg.get('token')
    modules = args.modules or os.environ.get('GPU_MCP_MODULES') or cfg.get('modules')
    workspace = args.workspace or args.project or os.environ.get('GPU_MCP_WORKSPACE') or cfg.get('workspace') or 'default'
    mode = args.mode or os.environ.get('GPU_MCP_MODE') or cfg.get('mode') or 'compact'
    if not url or not token:
        raise ValueError('Provide --url and --token (or --config / GPU_MCP_URL & GPU_MCP_TOKEN).')
    return GpuMcpClient(url, token, modules=modules, workspace=workspace, mode=mode, enforce_linux_tailnet=not args.no_tailnet_check)


def main():
    parser = argparse.ArgumentParser(description='GPU MCP v2 Cross-Platform Client (Stdio MCP Proxy & Sync CLI)')
    parser.add_argument('--config', default=None, help='Optional JSON file containing {url, token, modules?, workspace?, mode?}')
    parser.add_argument('--url', default=None, help='Host GPU MCP endpoint (e.g. http://<HOST_PRIVATE_IP>:18780)')
    parser.add_argument('--token', default=None, help='Peer Bearer token')
    parser.add_argument('--modules', default=None, help='Optional comma-separated module filter')
    parser.add_argument('--workspace', default=None, help='Default ephemeral workspace id (auto-created on server; default "default")')
    parser.add_argument('--project', default=None, help=argparse.SUPPRESS)
    parser.add_argument('--mode', choices=('compact', 'flat'), default=None, help='Tool exposure mode: compact (default, 5+1 tools) or flat')
    parser.add_argument('--no-tailnet-check', action='store_true', help='Skip Linux tailscaled.sock ACL check (dev only)')

    sub = parser.add_subparsers(dest='cmd')
    sub.add_parser('stdio', help='Run as MCP stdio server (default)')
    sub.add_parser('health', help='Check connection & allowed scope')

    p_sync = sub.add_parser('sync', help='Incrementally sync a local folder to an ephemeral server workspace')
    p_sync.add_argument('--dir', required=True)
    p_sync.add_argument('--workspace', dest='sync_ws', default=None)
    p_sync.add_argument('--delete-missing', action='store_true')

    p_pull = sub.add_parser('pull', help='Download an artifact by artifact_id')
    p_pull.add_argument('--artifact', required=True)
    p_pull.add_argument('--dest', required=True)

    p_pf = sub.add_parser('pull-file', help='Download a workspace file')
    p_pf.add_argument('--path', required=True)
    p_pf.add_argument('--dest', required=True)
    p_pf.add_argument('--workspace', dest='pf_ws', default=None)

    p_up = sub.add_parser('upload-comfy', help='Upload a local asset to ComfyUI')
    p_up.add_argument('--file', required=True)

    args = parser.parse_args()
    client = _load_connection(args)

    if not args.cmd or args.cmd == 'stdio':
        run_stdio_proxy(client)
    elif args.cmd == 'health':
        print(json.dumps(client.health(), ensure_ascii=False, indent=2))
    elif args.cmd == 'sync':
        print(json.dumps(client.sync_dir(args.dir, args.sync_ws, delete_missing=args.delete_missing), ensure_ascii=False, indent=2))
    elif args.cmd == 'pull':
        print(json.dumps(client.pull_artifact(args.artifact, args.dest), ensure_ascii=False, indent=2))
    elif args.cmd == 'pull-file':
        print(json.dumps(client.pull_workspace_file(args.path, args.dest, args.pf_ws), ensure_ascii=False, indent=2))
    elif args.cmd == 'upload-comfy':
        print(json.dumps(client.upload_comfy_file(args.file), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
