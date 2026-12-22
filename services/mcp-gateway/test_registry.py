"""End-to-end tests for Harbor unified multi-server stdio MCP registry (gpu, downloads, accounts + custom)."""
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import gateway as g
import registry as reg_mod


class RegistryTests(unittest.TestCase):
    def test_builtin_mcp_servers_start_pass_policy_and_route_through_gateway(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proj = root / 'demo-proj'
            proj.mkdir()
            svc_dir = root / 'services'
            svc_dir.mkdir(parents=True)
            (svc_dir / 'gpu.json').write_text(json.dumps({
                'data_dir': str(svc_dir / 'gpu-data'),
                'comfy_url': 'http://127.0.0.1:8188',
                'native': {'projects': [{'id': 'demo', 'name': 'Demo', 'root': str(proj),
                                         'godot_subdir': 'client', 'enabled': True}]},
            }), encoding='utf-8')

            reg = reg_mod.ServerRegistry(g.HERE, root, g.LocalServer)
            self.addCleanup(reg.close_all)
            reg.start_enabled()

            app = g.Gateway(None, root, registry=reg)
            st = app.state()
            # Zero blocked schemas across remote MCP modules; local-only modules (downloads/accounts)
            # are NEVER exposed to remote VPS agents.
            self.assertEqual(st['blocked'], 0)
            ids = {s['id']: s for s in st['servers']}
            self.assertEqual(set(ids), {'gpu', 'downloads', 'accounts'})
            for sid in ('gpu', 'downloads', 'accounts'):
                self.assertTrue(ids[sid]['running'], f'{sid} failed: {ids[sid]["error"]}')
            self.assertTrue(ids['gpu']['expose_mcp'])
            self.assertGreater(ids['gpu']['tool_count'], 0)
            self.assertIn('gpu__project_run_tests', app.tools)
            for local_only in ('downloads', 'accounts'):
                self.assertFalse(ids[local_only]['expose_mcp'])
                self.assertEqual(ids[local_only]['tool_count'], 0)
            self.assertFalse(any(name.startswith(('downloads__', 'accounts__')) for name in app.tools))

            # Default deny for remote MCP clients until authorized.
            self.assertEqual(app.handle('tools/list', {}), {'tools': []})
            with self.assertRaises(ValueError):
                app.handle('tools/call', {'name': 'gpu__list_projects'})

            # Authorize remote GPU tools and verify real JSON-RPC round-trip.
            app.preferences({
                'rules': {
                    'gpu__list_projects': 'filtered',
                    'gpu__project_run_tests': 'summary',
                },
                'budget': 4096,
            })
            listed = [t['name'] for t in app.handle('tools/list', {})['tools']]
            self.assertEqual(listed, ['gpu__list_projects', 'gpu__project_run_tests'])

            gpu_res = json.loads(app.handle('tools/call', {'name': 'gpu__list_projects'})['content'][0]['text'])
            self.assertEqual(gpu_res['count'], 1)
            self.assertEqual(gpu_res['projects'][0]['id'], 'demo')

            # Downloads and accounts work via local admin call_local, never via remote MCP tools/call.
            dl_res = json.loads(reg.call_local('downloads', 'list_downloads', {})['content'][0]['text'])
            self.assertEqual(dl_res['status'], 'ok')
            self.assertEqual(dl_res['jobs'], [])

            acc_res = json.loads(reg.call_local('accounts', 'list_profiles', {})['content'][0]['text'])
            self.assertEqual(acc_res['status'], 'ok')
            self.assertEqual(acc_res['profiles'], [])

            # Register a custom external stdio MCP server (sample.py), verify, then remove.
            app.server_action('register', {
                'id': 'custom_sample',
                'name': 'Custom Sample',
                'program': sys.executable,
                'args': ['-B', str(g.HERE / 'sample.py')],
                'auto_start': True,
            })
            self.assertIn('custom_sample__sample_status', app.tools)

            # Prompt Cache determinism: tools/list must be strictly sorted and byte-identical
            # after config hot-reload or external server restart.
            app.preferences({
                'rules': {
                    'gpu__list_projects': 'filtered',
                    'gpu__project_run_tests': 'summary',
                    'custom_sample__sample_status': 'summary',
                },
                'budget': 4096,
            })
            before_bytes = g.compact(app.handle('tools/list', {}))
            names = [t['name'] for t in app.handle('tools/list', {})['tools']]
            self.assertEqual(names, sorted(names))
            # Hot-reload built-in gpu config and restart external server — bytes must not drift.
            cfg = reg.get_config('gpu')
            app.save_server_config('gpu', cfg)
            app.server_action('restart', {'id': 'custom_sample'})
            after_bytes = g.compact(app.handle('tools/list', {}))
            self.assertEqual(before_bytes, after_bytes)

            # Built-in core modules cannot be stopped separately (single fixed schema).
            with self.assertRaises(ValueError):
                app.server_action('stop', {'id': 'accounts'})

            app.server_action('remove', {'id': 'custom_sample'})
            self.assertNotIn('custom_sample__sample_status', app.tools)
            self.assertNotIn('custom_sample__sample_status', app.rules)

            # Persistence: a new Gateway instance pointing at the same root reloads saved rules & budget.
            app.preferences({'rules': {'gpu__list_projects': 'filtered'}, 'budget': 8192})
            reloaded = g.Gateway(None, root, registry=reg)
            self.assertEqual(reloaded.rules, {'gpu__list_projects': 'filtered'})
            self.assertEqual(reloaded.budget, 8192)

    def test_server_management_routes_are_blocked_on_remote_tailscale_listener(self):
        with tempfile.TemporaryDirectory() as td:
            reg = reg_mod.ServerRegistry(g.HERE, Path(td), g.LocalServer)
            self.addCleanup(reg.close_all)
            app = g.Gateway(None, Path(td), registry=reg)
            app.config = {'peer': '127.0.0.1', 'token': 'a' * 64}
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with g.Server(('127.0.0.1', 0), g.handler(app, None)) as srv:
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                url = f'http://127.0.0.1:{srv.server_port}'
                try:
                    for route in ('/servers/start', '/servers/stop', '/servers/register', '/servers/config-get', '/servers/call'):
                        req = urllib.request.Request(url + route, data=b'{}',
                                                     headers={'Content-Type': 'application/json',
                                                              'Authorization': 'Bearer ' + 'a' * 64})
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            opener.open(req, timeout=4)
                        self.assertEqual(ctx.exception.code, 403)
                        ctx.exception.close()
                finally:
                    srv.shutdown()


if __name__ == '__main__':
    unittest.main()
