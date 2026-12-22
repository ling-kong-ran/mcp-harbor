"""Tests for MCP Harbor local aggregation (GPU Bridge, Orca Toolkit) and sync/update endpoints."""
import http.server
import json
from pathlib import Path
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.error
import urllib.request

import gateway as g
import hub
import updates


def start_fixture_server(handler_cls):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler_cls)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class HubTests(unittest.TestCase):
    def test_gpu_and_toolkit_clients_token_refresh_allowlist_and_partial_errors(self):
        gpu_state = {'token': 'a' * 64, 'projects': [{'id': 'demo', 'name': 'Demo', 'root': 'C:/demo'}], 'calls': 0}

        class FakeGpu(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, payload, html=False):
                raw = payload.encode('utf-8') if html else json.dumps(payload).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'text/html' if html else 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == '/':
                    return self.reply(200, f"<script>const token='{gpu_state['token']}';</script>", html=True)
                if self.headers.get('X-Admin-Token') != gpu_state['token']:
                    return self.reply(403, {'error': 'Reload'})
                if self.path == '/api/native':
                    gpu_state['calls'] += 1
                    return self.reply(200, {'engines': [{'engine': 'godot', 'installed': True, 'network_isolated': True}],
                                            'projects': gpu_state['projects'], 'jobs': [], 'render_capacity': {'maximum': 2}})
                if self.path == '/api/workflows':
                    return self.reply(200, {'workflows': [{'id': 'wf1', 'name': 'Flow 1', 'parameters': {}}]})
                return self.reply(404, {'error': 'Not found'})

            def do_POST(self):
                if self.headers.get('X-Admin-Token') != gpu_state['token']:
                    return self.reply(403, {'error': 'Reload'})
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if self.path == '/api/native/project':
                    return self.reply(200, {'saved': True, 'id': body.get('id')})
                return self.reply(404, {'error': 'Not found'})

        tk_token = 'b' * 64

        class FakeToolkit(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, code, payload, html=False):
                raw = payload.encode('utf-8') if html else json.dumps(payload).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'text/html' if html else 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == '/':
                    return self.reply(200, f'<script nonce="{tk_token}"></script>', html=True)
                if self.headers.get('X-Toolkit-Token') != tk_token:
                    return self.reply(403, {'error': 'Reload'})
                if self.path == '/api/status':
                    return self.reply(200, {'modules': {'accounts': {'enabled': True}, 'downloads': {'enabled': True}}})
                if self.path == '/api/accounts':
                    return self.reply(400, {'error': 'Remote environment offline'})
                if self.path == '/api/downloads/jobs':
                    return self.reply(200, {'jobs': [{'id': 'd1', 'name': 'a.png', 'status': 'complete', 'percent': 100}],
                                            'defaultFolder': 'C:/Downloads'})
                return self.reply(404, {'error': 'Not found'})

            def do_POST(self):
                if self.headers.get('X-Toolkit-Token') != tk_token:
                    return self.reply(403, {'error': 'Reload'})
                if self.path == '/api/downloads/pause-all':
                    return self.reply(200, {'ok': True})
                return self.reply(404, {'error': 'Not found'})

        gpu_srv = start_fixture_server(FakeGpu)
        self.addCleanup(gpu_srv.shutdown)
        self.addCleanup(gpu_srv.server_close)
        tk_srv = start_fixture_server(FakeToolkit)
        self.addCleanup(tk_srv.shutdown)
        self.addCleanup(tk_srv.server_close)

        local_hub = hub.LocalHub(gpu_port=gpu_srv.server_port, toolkit_port=tk_srv.server_port)
        snap = local_hub.gpu_snapshot()
        self.assertTrue(snap['online'])
        self.assertEqual(snap['workflows'][0]['id'], 'wf1')

        # Rotate token on GPU bridge and ensure automatic 403 retry succeeds.
        gpu_state['token'] = 'c' * 64
        saved = local_hub.gpu_action('project', {'id': 'assetstudio'})
        self.assertEqual(saved, {'saved': True, 'id': 'assetstudio'})

        # Disallowed route/action fails closed.
        with self.assertRaises(hub.HubError):
            local_hub.gpu_action('shell', {})
        with self.assertRaises(hub.HubError):
            local_hub.gpu.request('/api/secret')

        # Toolkit snapshot isolates per-module failure (accounts 400 doesn't break downloads).
        tk = local_hub.toolkit_snapshot(include_accounts=True, include_downloads=True)
        self.assertTrue(tk['online'])
        self.assertIn('offline', tk['accounts_error'])
        self.assertEqual(tk['downloads']['jobs'][0]['id'], 'd1')
        self.assertEqual(local_hub.toolkit_action('downloads-pause-all', {}), {'ok': True})

    def test_hub_and_update_routes_are_strictly_local_admin_only(self):
        app = g.Gateway(SimpleNamespace(tools=[]), None)
        app.config = {'peer': '127.0.0.1', 'token': 'a' * 64}
        app.hub = SimpleNamespace(
            gpu_snapshot=lambda: {'online': False, 'port': 18773, 'error': 'offline'},
            toolkit_snapshot=lambda **kw: {'online': False, 'port': 18774, 'error': 'offline'},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def call(url, path, headers, body=b'{}'):
            req = urllib.request.Request(url + path, data=body, headers={'Content-Type': 'application/json', **headers})
            try:
                with opener.open(req, timeout=4) as res:
                    return res.status, json.loads(res.read().decode('utf-8'))
            except urllib.error.HTTPError as err:
                text = err.read().decode('utf-8', errors='replace')
                err.close()
                return err.code, text

        # Remote Tailscale listener (session=None) must reject all /hub/* and /updates/* routes.
        with g.Server(('127.0.0.1', 0), g.handler(app, None)) as srv:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f'http://127.0.0.1:{srv.server_port}'
            try:
                auth = {'Authorization': 'Bearer ' + 'a' * 64}
                for route in ('/hub/gpu/state', '/hub/gpu/action', '/hub/toolkit/state', '/hub/sync/run', '/updates/check'):
                    code, _ = call(url, route, auth)
                    self.assertEqual(code, 403, f'{route} must be rejected on remote listener')
            finally:
                srv.shutdown()

        # Local admin listener (session set) serves /hub/* only with matching X-Session and Origin.
        session = 'd' * 64
        with g.Server(('127.0.0.1', 0), g.handler(app, session)) as srv:
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            url = f'http://127.0.0.1:{srv.server_port}'
            try:
                code, _ = call(url, '/hub/gpu/state', {'Origin': url})
                self.assertEqual(code, 403)
                ok_hdr = {'Origin': url, 'X-Session': session}
                code, data = call(url, '/hub/gpu/state', ok_hdr)
                self.assertEqual(code, 200)
                self.assertFalse(data['online'])
                code, data = call(url, '/hub/toolkit/state', ok_hdr)
                self.assertEqual(code, 200)
                self.assertFalse(data['online'])
            finally:
                srv.shutdown()

    def test_sync_bundle_collection_and_remote_script_compile(self):
        files, digest = hub.collect_gpu_plugin_bundle(g.GPU)
        self.assertIn('plugin/client.py', files)
        self.assertIn('.claude-plugin/marketplace.json', files)
        self.assertEqual(len(digest), 16)
        relay_files = hub.collect_relay_bundle(g.HERE, g.GPU)
        self.assertIn('relay.py', relay_files)
        self.assertIn('client_update.py', relay_files)
        compile(hub.REMOTE_SYNC_SCRIPT, 'remote_sync.py', 'exec')

    def test_updater_check_now_source_mode_reports_without_overwriting(self):
        worker = updates.Updater(Path.cwd())
        worker.enabled = False
        with patch.object(updates, 'fetch', side_effect=urllib.error.HTTPError('https://x', 404, 'nf', {}, None)):
            info = worker.check_now()
        self.assertEqual(info['version'], updates.VERSION)
        self.assertFalse(info['ready'])
        self.assertEqual(info['status'], '暂无稳定发布')

    def test_embedded_gpu_runtime_hosts_bridge_without_separate_admin_port(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / 'myproj'
            proj.mkdir()
            cfg = {
                'listen': '127.0.0.1',
                'port': 0,
                'allowed_peers': ['100.70.0.9'],
                'token': 'e' * 64,
                'data_dir': str(root / 'bridge-data'),
                'auto_setup_privacy': False,
                'comfy_url': 'http://127.0.0.1:8188',
                'native': {'projects': [{'id': 'demo', 'name': 'Demo', 'root': str(proj), 'godot_subdir': 'client', 'enabled': True}]},
            }
            cfg_file = root / 'config.json'
            cfg_file.write_text(json.dumps(cfg), encoding='utf-8')
            local_hub = hub.LocalHub(gpu_port=1, toolkit_port=1, gpu_config_path=cfg_file)
            import tailnet
            with patch.object(tailnet, 'address', side_effect=lambda x: x):
                started = local_hub.gpu_action('embedded-start', {})
            self.addCleanup(lambda: local_hub.gpu_action('embedded-stop', {}))
            self.assertTrue(started['started'])
            self.assertEqual(started['mode'], 'embedded')
            snap = local_hub.gpu_snapshot()
            self.assertTrue(snap['online'])
            self.assertEqual(snap['mode'], 'embedded')
            self.assertIsNone(snap['port'])
            self.assertEqual(snap['native']['projects'][0]['id'], 'demo')
            saved = local_hub.gpu_action('project', {
                'id': 'demo', 'name': 'Demo', 'root': str(proj),
                'godot_subdir': 'tools/godot', 'unity_subdir': 'tools/unity', 'enabled': True,
            })
            self.assertEqual(saved, {'saved': True})
            snap2 = local_hub.gpu_snapshot()
            self.assertEqual(snap2['native']['projects'][0]['unity_subdir'], 'tools/unity')
            local_hub.gpu_action('embedded-stop', {})
            self.assertFalse(local_hub.embedded_gpu.running)


if __name__ == '__main__':
    unittest.main()
