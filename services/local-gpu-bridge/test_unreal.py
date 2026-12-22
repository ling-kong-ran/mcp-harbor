"""Tests for Unreal Engine 5.8 official ModelContextProtocol HTTP adapter."""
import http.server
import json
import pathlib
import tempfile
import threading
import types
import unittest
from unittest.mock import Mock

from native_control import NativeControl
from native_unreal import _parse_mcp_response
from render_capacity import RenderCapacity


class _FakeMcpHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        if self.path != '/mcp':
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get('Content-Length', '0'))
        req = json.loads(self.rfile.read(length).decode('utf-8'))
        method = req.get('method')
        rid = req.get('id')
        srv = self.server

        if method == 'initialize':
            srv.session_id = f'sess-{srv.init_count}'
            srv.init_count += 1
            body = json.dumps({
                'jsonrpc': '2.0',
                'id': rid,
                'result': {
                    'protocolVersion': '2025-06-18',
                    'capabilities': {'tools': {'listChanged': True}},
                    'serverInfo': {'name': 'UnrealMCP', 'version': '5.8'},
                },
            }).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Mcp-Session-Id', srv.session_id)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        sess = self.headers.get('Mcp-Session-Id')
        if not sess or sess != srv.session_id:
            self.send_response(404)
            self.end_headers()
            return

        if method == 'notifications/initialized':
            self.send_response(202)
            self.end_headers()
            return

        if srv.expire_once and method == 'tools/call':
            srv.expire_once = False
            srv.session_id = 'expired'
            self.send_response(404)
            self.end_headers()
            return

        if method == 'ping':
            result = {}
        elif method == 'tools/list':
            result = {
                'tools': [
                    {'name': 'list_actors', 'description': 'List actors in the current level', 'inputSchema': {'type': 'object', 'properties': {}}},
                    {'name': 'shell_exec', 'description': 'Dangerous shell', 'inputSchema': {'type': 'object', 'properties': {}}},
                    {'name': 'mcp_client_connect', 'description': 'Outbound MCP', 'inputSchema': {'type': 'object', 'properties': {}}},
                ]
            }
        elif method == 'tools/call':
            params = req.get('params') or {}
            result = {
                'content': [{
                    'type': 'text',
                    'text': f"Actor at D:\\UE_5.8\\Secret\\Map.umap\nPeer 192.168.1.99 for {params.get('name')}",
                }],
                'isError': False,
            }
        else:
            self.send_response(400)
            self.end_headers()
            return

        body = json.dumps({'jsonrpc': '2.0', 'id': rid, 'result': result}).encode('utf-8')
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _FakeProcess:
    def __init__(self):
        self.alive = True
        self.stopped = False

    def poll(self):
        return None if self.alive else 0

    def stop(self):
        self.stopped = True
        self.alive = False

    def close(self):
        self.alive = False


class UnrealControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.proj = self.root / 'my_ue_game'
        self.proj.mkdir()
        (self.proj / 'Game.uproject').write_text('{"FileVersion": 3}', encoding='utf-8')
        self.exe = self.root / 'UnrealEditor-LocalGpu.exe'
        self.exe.write_bytes(b'stub')

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _FakeMcpHandler)
        self.server.session_id = None
        self.server.init_count = 0
        self.server.expire_once = False
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

        self.guard = types.SimpleNamespace(ready=Mock(return_value=True), require=Mock())
        self.cfg = {
            'data_dir': str(self.root / 'data'),
            'native': {
                'unreal_executable': str(self.exe),
                'projects': [{
                    'id': 'uegame',
                    'name': 'UE Game',
                    'root': str(self.proj),
                    'enabled': True,
                }],
            },
        }

    def test_sse_parser_handles_event_stream_and_json(self):
        self.assertEqual(_parse_mcp_response(b'{"result":{"ok":true}}', 'application/json')['result']['ok'], True)
        sse = b'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"v":42}}\n\n'
        self.assertEqual(_parse_mcp_response(sse, 'text/event-stream')['result']['v'], 42)

    def test_start_handshake_filter_redact_reinit_and_stop(self):
        launched = {}
        fake_proc = _FakeProcess()

        def factory(args, cwd, log, env=None, show_window=False, process_limit=1):
            launched['args'] = list(args)
            launched['cwd'] = cwd
            launched['process_limit'] = process_limit
            launched['show_window'] = show_window
            return fake_proc

        control = NativeControl(self.cfg, guard=self.guard, process_factory=factory)
        control.capacity = RenderCapacity(2, probe=lambda: 4)
        control.unreal._allocate_port = lambda: self.port

        started = control.unreal.start('uegame', render_offscreen=True)
        self.assertTrue(started['started'])
        self.assertEqual(launched['process_limit'], 128)
        self.assertFalse(launched['show_window'])
        self.assertIn('-EnablePlugins=ModelContextProtocol,AllToolsets,PythonScriptPlugin', launched['args'])
        self.assertIn('-DisablePlugins=MCPClientToolset', launched['args'])
        self.assertIn('-ModelContextProtocolStartServer', launched['args'])
        self.assertIn(f'-ModelContextProtocolPort={self.port}', launched['args'])
        self.assertIn('-ini:Engine:[HTTPServer.Listeners]:DefaultBindAddress=127.0.0.1', launched['args'])
        self.assertIn('-RenderOffscreen', launched['args'])

        st = control.unreal.state('uegame')
        self.assertTrue(st['running'])
        self.assertTrue(st['ready'])

        catalog = control.unreal.tools('uegame')
        names = [t['name'] for t in catalog['tools']]
        self.assertEqual(names, ['list_actors'])
        self.assertNotIn('shell_exec', names)
        self.assertNotIn('mcp_client_connect', names)

        # Denied tools rejected even if called directly.
        with self.assertRaisesRegex(ValueError, 'not exposed'):
            control.unreal.call('uegame', 'shell_exec', {})

        # Session expiration (404) automatically re-initializes and redacts local paths/IPs.
        self.server.expire_once = True
        res = control.unreal.call('uegame', 'list_actors', {})
        text = res['content'][0]['text']
        self.assertNotIn('D:\\UE_5.8', text)
        self.assertNotIn('192.168.1.99', text)
        self.assertIn('[local path]', text)
        self.assertIn('[address]', text)
        self.assertGreaterEqual(self.server.init_count, 2)

        stopped = control.unreal.stop('uegame')
        self.assertTrue(stopped['stopped'])
        self.assertTrue(fake_proc.stopped)
        self.assertFalse(control.unreal.state('uegame')['running'])

    def test_fails_closed_when_firewall_not_ready_or_uproject_traversal(self):
        self.guard.require = Mock(side_effect=ValueError('firewall missing'))
        control = NativeControl(self.cfg, guard=self.guard)
        control.capacity = RenderCapacity(2, probe=lambda: 4)
        with self.assertRaisesRegex(ValueError, 'firewall missing'):
            control.unreal.start('uegame')
        with self.assertRaises(ValueError):
            control.unreal.start('uegame', uproject='../outside.uproject')
        with self.assertRaises(ValueError):
            control.unreal.start('uegame', project_subdir='../outside')

    def test_start_supports_relative_project_subdir_and_blocks_switching_while_running(self):
        sub = self.proj / 'tools' / 'vfx_verify' / 'unreal_clean'
        sub.mkdir(parents=True)
        (sub / 'CleanFX.uproject').write_text('{"FileVersion": 3}', encoding='utf-8')
        launched = {}
        fake_proc = _FakeProcess()

        def factory(args, cwd, log, env=None, show_window=False, process_limit=1):
            launched['args'] = list(args)
            launched['cwd'] = cwd
            return fake_proc

        control = NativeControl(self.cfg, guard=self.guard, process_factory=factory)
        control.capacity = RenderCapacity(2, probe=lambda: 4)
        control.unreal._allocate_port = lambda: self.port

        started = control.unreal.start('uegame', project_subdir='tools/vfx_verify/unreal_clean')
        self.assertTrue(started['started'])
        self.assertEqual(started['project_subdir'], 'tools/vfx_verify/unreal_clean')
        self.assertEqual(started['uproject'], 'tools/vfx_verify/unreal_clean/CleanFX.uproject')
        self.assertEqual(launched['cwd'], sub.resolve())

        same = control.unreal.start('uegame', project_subdir='tools/vfx_verify/unreal_clean')
        self.assertTrue(same['already_running'])
        with self.assertRaisesRegex(ValueError, 'project_subdir'):
            control.unreal.start('uegame', project_subdir='')
        control.unreal.stop('uegame')


if __name__ == '__main__':
    unittest.main()
