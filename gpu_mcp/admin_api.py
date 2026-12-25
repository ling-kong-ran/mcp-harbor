"""Loopback-only (127.0.0.1) Admin JSON API & static UI handler (pure-service control plane)."""
import copy
import hmac
import http.server
import json
import pathlib
import secrets

from gpu_mcp import ALL_MODULES, __version__
from gpu_mcp.config import import_from_v1, legacy_v1_config_path
from gpu_mcp.fingerprint import CPU_PRESETS, GPU_PRESETS, LOCALE_PRESETS, TIMEZONE_PRESETS
from gpu_mcp.sandbox import cleanup_workspace_sandbox
from gpu_mcp.tools import build_tools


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
            self.connection.settimeout(30)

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
                'legacy_v1_available': legacy_v1_config_path().is_file(),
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

                if self.path == '/api/allowed-dirs/save':
                    entry = runtime.config_store.upsert_allowed_dir(body)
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

                if self.path == '/api/import-v1':
                    imported = import_from_v1(body.get('path') or None)
                    runtime.config_store.update_engines(imported['engines'])
                    runtime.sync_fingerprint_protection()
                    runtime.guard.invalidate()
                    runtime.ensure_default_privacy()
                    return self._send(200, {'state': self._snapshot()})

                return self._send(404, {'error': 'Unknown admin endpoint.'})
            except Exception as exc:
                return self._send(400, {'error': str(exc)[:600]})

        do_GET = do_POST = _dispatch

    return AdminHandler
