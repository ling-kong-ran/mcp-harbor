"""Multi-interface private HTTP server (MCP Streamable HTTP + binary sync/artifact API) & loopback Admin server."""
import http.server
import json
import logging
import os
import pathlib
import re
import secrets
import shutil
import threading
import urllib.parse

from gpu_mcp.admin_api import make_admin_handler
from gpu_mcp.privacy import redact_json, redact_text
from gpu_mcp.protocol import McpProtocolHandler

MAX_JSON_BODY = 32 * 1024 * 1024


def _ascii_header_filename(name):
    raw = pathlib.PurePosixPath(str(name or 'output.bin')).name
    clean = ''.join(ch if 32 <= ord(ch) < 127 and ch not in '\\/"\r\n' else '_' for ch in raw).strip('.')[:150]
    return clean or 'output.bin'


class _ThreadingServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = os.name != 'nt'

    def handle_error(self, request, client_address):
        logging.debug('Client connection closed unexpectedly')


def make_remote_handler(runtime, mcp_handler):
    class RemoteHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        server_version = 'GpuMcp'
        sys_version = ''

        def setup(self):
            super().setup()
            self.connection.settimeout(120)

        def log_message(self, fmt, *args):
            pass  # Never log tokens or prompts.

        def send_response(self, code, message=None):
            self.send_response_only(code, message)

        def _send_json(self, code, obj, extra_headers=None):
            data = json.dumps(redact_json(obj), ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _send_empty(self, code, extra_headers=None):
            self.send_response(code)
            self.send_header('Content-Length', '0')
            self.send_header('Cache-Control', 'no-store')
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()

        def _read_json(self):
            if self.headers.get('Transfer-Encoding'):
                raise ValueError('Chunked JSON requests are not supported.')
            size = int(self.headers.get('Content-Length', '0'))
            if size <= 0 or size > MAX_JSON_BODY:
                raise ValueError('Invalid JSON request Content-Length.')
            raw = self.rfile.read(size)
            val = json.loads(raw)
            if not isinstance(val, dict):
                raise ValueError('Expected JSON object.')
            return val

        def _auth(self):
            local_ip = self.connection.getsockname()[0]
            remote_ip = self.client_address[0]
            return runtime.authenticator.authenticate(local_ip, remote_ip, self.headers)

        def _handle(self):
            peer = self._auth()
            if not peer:
                self.close_connection = True
                return self._send_json(403, {'error': 'Access denied.'})

            parsed = urllib.parse.urlsplit(self.path)
            route = parsed.path
            try:
                # 1. Standard MCP Streamable HTTP endpoint (+ scoped paths)
                if route == '/mcp' or route.startswith('/mcp/'):
                    if self.command == 'DELETE':
                        return self._send_empty(204)
                    if self.command != 'POST':
                        return self._send_json(405, {'error': 'Use POST for MCP Streamable HTTP.'}, extra_headers={'Allow': 'POST, DELETE'})
                    msg = self._read_json()
                    sid = self.headers.get('Mcp-Session-Id')
                    code, reply, hdrs = mcp_handler.handle_jsonrpc(peer, self.path, msg, session_id=sid)
                    if reply is None:
                        return self._send_empty(code, hdrs)
                    return self._send_json(code, reply, hdrs)

                # 2. Health & scope discovery
                if self.command == 'GET' and route == '/api/v2/health':
                    return self._send_json(200, {
                        'ok': True,
                        'peer_id': peer['id'],
                        'allowed_modules': peer.get('allowed_modules', []),
                        'allow_scripts': bool(peer.get('allow_scripts', False)),
                        'workspaces': runtime.workspaces.list_workspaces(peer=peer),
                        'capacity': runtime.scheduler.remote_status(),
                    })

                # 3. Pure CAS incremental file sync (auto-creates workspace on demand!)
                if self.command == 'POST' and route == '/api/v2/sync/plan':
                    body = self._read_json()
                    wid = body.get('workspace_id') or body.get('project_id') or 'default'
                    res = runtime.sync.create_plan(
                        wid, body.get('files', []),
                        delete_missing=bool(body.get('delete_missing', False)),
                        peer=peer,
                    )
                    return self._send_json(201, res)

                m_blob = re.fullmatch(r'/api/v2/sync/blob/([a-fA-F0-9]{64})', route)
                if self.command == 'PUT' and m_blob:
                    size = int(self.headers.get('Content-Length', '-1'))
                    offset = int(self.headers.get('X-Blob-Offset', '0'))
                    total_hdr = self.headers.get('X-Blob-Total')
                    total = int(total_hdr) if total_hdr is not None else None
                    plan_id = self.headers.get('X-Plan-Id')
                    res = runtime.sync.put_blob(
                        m_blob.group(1), self.rfile, size,
                        offset=offset, total_size=total, peer=peer, plan_id=plan_id,
                    )
                    if not res.get('complete') and res.get('offset') != offset + size:
                        self.close_connection = True
                    return self._send_json(200, res)

                if self.command == 'POST' and route == '/api/v2/sync/commit':
                    body = self._read_json()
                    res = runtime.sync.commit_plan(body['plan_id'], peer=peer)
                    return self._send_json(200, res)

                # 4. Raw binary ComfyUI asset upload (zero base64)
                if self.command == 'POST' and route == '/api/v2/comfy/upload':
                    if 'comfyui' not in (peer.get('allowed_modules') or []):
                        return self._send_json(403, {'error': 'comfyui module is not enabled for this peer.'})
                    qs = urllib.parse.parse_qs(parsed.query)
                    filename = (qs.get('filename') or ['input.png'])[0]
                    size = int(self.headers.get('Content-Length', '-1'))
                    if size <= 0 or size > 64 * 1024 * 1024:
                        raise ValueError('Upload size must be 1 byte to 64 MB.')
                    raw = self.rfile.read(size)
                    res = runtime.comfy.upload_asset(filename, raw)
                    return self._send_json(201, res)

                # 5. Raw binary artifact streaming download
                m_art = re.fullmatch(r'/api/v2/artifacts/([a-f0-9]{32})', route)
                if self.command == 'GET' and m_art:
                    rec, fpath = runtime.artifacts.get(m_art.group(1), peer_id=peer['id'])
                    size = fpath.stat().st_size
                    fname = rec['filename']
                    self.send_response(200)
                    self.send_header('Content-Type', rec.get('mime_type', 'application/octet-stream'))
                    self.send_header('Content-Length', str(size))
                    self.send_header('X-Content-Sha256', rec['sha256'])
                    self.send_header('X-Filename', _ascii_header_filename(fname))
                    self.send_header('X-Filename-Utf8', urllib.parse.quote(fname, safe=''))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    with fpath.open('rb') as src:
                        shutil.copyfileobj(src, self.wfile, 1024 * 1024)
                    return

                # 6. Raw binary (or redacted text) workspace file download
                m_wf = re.fullmatch(r'/api/v2/workspace/([a-z0-9._-]+)/file', route)
                if self.command == 'GET' and m_wf:
                    qs = urllib.parse.parse_qs(parsed.query)
                    rel = (qs.get('path') or [''])[0]
                    fpath, digest = runtime.workspaces.prepare_download(m_wf.group(1), rel, peer=peer)
                    size = fpath.stat().st_size
                    fname = pathlib.PurePosixPath(rel).name
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Length', str(size))
                    self.send_header('X-Content-Sha256', digest)
                    self.send_header('X-Filename', _ascii_header_filename(fname))
                    self.send_header('X-Filename-Utf8', urllib.parse.quote(fname, safe=''))
                    self.send_header('Cache-Control', 'no-store')
                    self.end_headers()
                    with fpath.open('rb') as src:
                        shutil.copyfileobj(src, self.wfile, 1024 * 1024)
                    return

                return self._send_json(404, {'error': 'Unknown endpoint.'})
            except (ValueError, KeyError, TypeError) as exc:
                if self.command in ('PUT', 'POST'):
                    self.close_connection = True
                return self._send_json(400, {'error': redact_text(str(exc))[:1200]})
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True
            except Exception:
                if self.command in ('PUT', 'POST'):
                    self.close_connection = True
                logging.exception('Remote API error on %s', route)
                return self._send_json(500, {'error': 'Internal server error.'})

        do_GET = do_POST = do_PUT = do_DELETE = _handle

    return RemoteHandler


class GpuMcpServer:
    """Manages private remote listeners + loopback 127.0.0.1 Web Admin server."""

    def __init__(self, runtime):
        self.runtime = runtime
        self.mcp_handler = McpProtocolHandler(runtime)
        self.admin_token = secrets.token_hex(32)
        self._lock = threading.Lock()
        self.remote_servers = {}  # listen_ip -> HTTPServer
        self.admin_server = None

    def sync_listeners(self):
        """Bind/unbind remote HTTP servers to match configured private listen IPs."""
        port = int(self.runtime.config_store.data.get('port', 18780))
        desired = set(self.runtime.config_store.active_listen_ips())
        with self._lock:
            # Stop removed listeners
            for ip in list(self.remote_servers):
                if ip not in desired:
                    srv = self.remote_servers.pop(ip)
                    try:
                        srv.shutdown()
                        srv.server_close()
                    except Exception:
                        pass
            # Start new listeners
            errors = {}
            for ip in sorted(desired):
                if ip in self.remote_servers:
                    continue
                try:
                    srv = _ThreadingServer((ip, port), make_remote_handler(self.runtime, self.mcp_handler))
                    threading.Thread(target=srv.serve_forever, name=f'gpumcp-{ip}', daemon=True).start()
                    self.remote_servers[ip] = srv
                    logging.info('Listening on %s:%s', ip, port)
                except OSError as exc:
                    errors[ip] = str(exc)
                    logging.warning('Could not bind %s:%s (%s)', ip, port, exc)
            return {'listening': sorted(self.remote_servers.keys()), 'port': port, 'errors': errors}

    def start_admin(self, port=None):
        admin_port = int(port if port is not None else self.runtime.config_store.data.get('admin_port', 18781))
        handler_cls = make_admin_handler(self.runtime, self, self.admin_token)
        self.admin_server = _ThreadingServer(('127.0.0.1', admin_port), handler_cls)
        actual_port = self.admin_server.server_port
        threading.Thread(target=self.admin_server.serve_forever, name='gpumcp-admin', daemon=True).start()
        return f'http://127.0.0.1:{actual_port}/'

    def stop(self):
        with self._lock:
            for srv in self.remote_servers.values():
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
            self.remote_servers.clear()
        if self.admin_server:
            try:
                self.admin_server.shutdown()
                self.admin_server.server_close()
            except Exception:
                pass
            self.admin_server = None
