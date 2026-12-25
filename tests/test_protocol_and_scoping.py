"""Unit tests for pure-service compact progressive tools & lazy gpu_help discovery."""
import json
import pathlib
import tempfile
import unittest

from gpu_mcp import ALL_MODULES
from gpu_mcp.protocol import McpProtocolHandler, parse_scope_from_url
from gpu_mcp.runtime import GpuMcpRuntime


class TestProtocolAndScoping(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name)
        cfg_path = self.base / 'config.json'
        cfg_path.write_text(json.dumps({'data_dir': str(self.base / 'data')}), encoding='utf-8')
        self.rt = GpuMcpRuntime(cfg_path)
        self.peer = self.rt.config_store.upsert_peer({
            'id': 'win11-vm',
            'name': 'Win11 VM',
            'peer_ip': '10.203.73.2',
            'listen_ip': '10.203.73.1',
            'network_type': 'private_wg',
            'allowed_modules': list(ALL_MODULES),
            'allow_scripts': True,
        })
        self.limited_peer = self.rt.config_store.upsert_peer({
            'id': 'limited',
            'name': 'Limited',
            'peer_ip': '10.203.73.9',
            'listen_ip': '10.203.73.1',
            'network_type': 'private_wg',
            'allowed_modules': ['comfyui'],
        })
        self.mcp = McpProtocolHandler(self.rt)

    def tearDown(self):
        self.rt.shutdown()
        self.tmp.cleanup()

    def _list_tools(self, peer, url):
        code, reply, _ = self.mcp.handle_jsonrpc(peer, url, {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}})
        self.assertEqual(code, 200)
        return reply['result']['tools']

    def test_url_scope_parsing(self):
        self.assertEqual(parse_scope_from_url('/mcp'), (None, None, 'compact'))
        self.assertEqual(parse_scope_from_url('/mcp?workspace=my_game'), (None, 'my_game', 'compact'))
        self.assertEqual(parse_scope_from_url('/mcp?mode=flat&modules=unreal,comfyui'), (['unreal', 'comfyui'], None, 'flat'))
        self.assertEqual(parse_scope_from_url('/mcp/modules/godot+blender'), (['godot', 'blender'], None, 'compact'))

    def test_compact_mode_covers_all_7_engines_without_host_projects(self):
        compact_tools = self._list_tools(self.peer, '/mcp')
        flat_all = self._list_tools(self.peer, '/mcp?mode=flat')
        ws_compact = self._list_tools(self.peer, '/mcp?workspace=brand-new-ws')

        self.assertEqual([t['name'] for t in compact_tools], ['gpu_artifact', 'gpu_help', 'gpu_job', 'gpu_run', 'gpu_workspace'])
        # No pre-registered host project needed! All 7 engines are immediately available.
        run_tool = next(t for t in ws_compact if t['name'] == 'gpu_run')
        self.assertEqual(set(run_tool['inputSchema']['properties']['engine']['enum']), set(ALL_MODULES))

        compact_bytes = len(json.dumps(compact_tools, separators=(',', ':')))
        flat_bytes = len(json.dumps(flat_all, separators=(',', ':')))
        self.assertLess(compact_bytes, flat_bytes * 0.28)

        comfy_compact = self._list_tools(self.peer, '/mcp?modules=comfyui')
        self.assertEqual([t['name'] for t in comfy_compact], ['gpu_artifact', 'gpu_help', 'gpu_job', 'gpu_run'])

        for t in compact_tools + flat_all:
            self.assertTrue(t.get('description') and len(t['description']) >= 15)

    def test_lazy_gpu_help_and_zero_setup_workspace_write(self):
        _, r_bl, _ = self.mcp.handle_jsonrpc(
            self.peer, '/mcp',
            {'jsonrpc': '2.0', 'id': 11, 'method': 'tools/call', 'params': {'name': 'gpu_help', 'arguments': {'engine': 'blender'}}},
        )
        bl_doc = json.loads(r_bl['result']['content'][0]['text'])
        self.assertEqual(bl_doc['engine'], 'blender')
        self.assertIn('run', bl_doc['actions'])

        # Write directly to a brand-new workspace without any host project setup!
        _, r_wr, _ = self.mcp.handle_jsonrpc(
            self.peer, '/mcp?workspace=ephemeral-1',
            {'jsonrpc': '2.0', 'id': 12, 'method': 'tools/call', 'params': {
                'name': 'gpu_workspace',
                'arguments': {'action': 'write', 'arguments': {'files': [{'path': 'hello.txt', 'content': 'world'}]}},
            }},
        )
        self.assertFalse(r_wr['result']['isError'])
        wr_data = json.loads(r_wr['result']['content'][0]['text'])
        self.assertEqual(wr_data['workspace_id'], 'ephemeral-1')

    def test_peer_cannot_escalate_disallowed_module(self):
        _, reply, _ = self.mcp.handle_jsonrpc(
            self.limited_peer, '/mcp?modules=unreal',
            {'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}},
        )
        self.assertIn('error', reply)
        self.assertIn('not permitted', reply['error']['message'])

    def test_invalid_engine_action_returns_actionable_hint(self):
        _, reply, _ = self.mcp.handle_jsonrpc(
            self.peer, '/mcp',
            {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call', 'params': {'name': 'gpu_run', 'arguments': {'engine': 'blender', 'action': 'bogus'}}},
        )
        res = reply['result']
        self.assertTrue(res['isError'])
        self.assertIn('Valid: run, tasks, cancel, stop', res['content'][0]['text'])


if __name__ == '__main__':
    unittest.main()
