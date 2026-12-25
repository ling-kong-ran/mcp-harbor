"""End-to-end HTTP + Streamable MCP + Cross-platform Client + Admin UI tests (zero host projects)."""
import http.client
import json
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest

from client.gpu_mcp_client import GpuMcpClient
from gpu_mcp import ALL_MODULES
from gpu_mcp.runtime import GpuMcpRuntime
from gpu_mcp.server import GpuMcpServer, _ThreadingServer, make_remote_handler
from tests.test_privacy import _sample_png_with_metadata


class TestE2E(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name)
        self.vm_proj = self.base / 'vm-proj'
        self.vm_proj.mkdir()
        (self.vm_proj / 'Game.uproject').write_text('{"EngineAssociation":"5.8"}', encoding='utf-8')
        (self.vm_proj / 'Content').mkdir()
        (self.vm_proj / 'Content/data.txt').write_text('level-1', encoding='utf-8')

        cfg_path = self.base / 'config.json'
        cfg_path.write_text(json.dumps({'data_dir': str(self.base / 'data')}), encoding='utf-8')
        self.rt = GpuMcpRuntime(cfg_path)
        self.token = 'a' * 64
        self.rt.config_store.data['peers'].append({
            'id': 'loop-test',
            'name': 'Loopback Test Peer',
            'peer_ip': '127.0.0.1',
            'listen_ip': '127.0.0.1',
            'network_type': 'private_wg',
            'token': self.token,
            'allowed_modules': list(ALL_MODULES),
            'allow_scripts': True,
            'enabled': True,
        })
        self.server = GpuMcpServer(self.rt)
        self.http_srv = _ThreadingServer(('127.0.0.1', 0), make_remote_handler(self.rt, self.server.mcp_handler))
        self.port = self.http_srv.server_port
        self.server.remote_servers['127.0.0.1'] = self.http_srv
        threading.Thread(target=self.http_srv.serve_forever, daemon=True).start()
        self.admin_url = self.server.start_admin(port=0)
        self.admin_port = self.server.admin_server.server_port

    def tearDown(self):
        self.server.stop()
        self.rt.shutdown()
        self.tmp.cleanup()

    def test_auth_blocks_bad_token_and_origin_header(self):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        conn.request('GET', '/api/v2/health', headers={'Authorization': 'Bearer ' + '0' * 64})
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        conn.request('GET', '/api/v2/health', headers={'Authorization': 'Bearer ' + self.token, 'Origin': 'http://evil.local'})
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

    def test_zero_host_project_client_sync_artifact_pull_and_compact_mcp(self):
        # Host has ZERO projects registered — client simply pushes to workspace 'ue-demo'!
        client = GpuMcpClient(f'http://127.0.0.1:{self.port}', self.token, workspace='ue-demo', enforce_linux_tailnet=False)

        h = client.health()
        self.assertTrue(h['ok'])
        self.assertEqual(h['workspaces'], [])

        init = client.mcp_rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18'}})
        self.assertEqual(init['result']['serverInfo']['name'], 'gpu-mcp')
        self.assertTrue(client.session_id)

        listed = client.mcp_rpc({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}})
        names = [t['name'] for t in listed['result']['tools']]
        self.assertEqual(names, ['gpu_artifact', 'gpu_help', 'gpu_job', 'gpu_run', 'gpu_workspace'])
        run_tool = next(t for t in listed['result']['tools'] if t['name'] == 'gpu_run')
        self.assertEqual(set(run_tool['inputSchema']['properties']['engine']['enum']), set(ALL_MODULES))

        # Incremental push from VM folder to auto-created server workspace (zero base64!)
        s1 = client.sync_dir(str(self.vm_proj))
        self.assertEqual(s1['status'], 'applied')
        self.assertEqual(s1['blobs_uploaded'], 2)

        ws_root = self.base / 'data' / 'workspaces' / 'loop-test' / 'ue-demo'
        self.assertEqual((ws_root / 'Content/data.txt').read_text(encoding='utf-8'), 'level-1')

        # Modify 1 file -> second sync uploads ONLY 1 blob
        (self.vm_proj / 'Content/data.txt').write_text('level-2', encoding='utf-8')
        s2 = client.sync_dir(str(self.vm_proj))
        self.assertEqual(s2['blobs_uploaded'], 1)
        self.assertEqual(s2['stats']['same'], 1)
        self.assertEqual(s2['stats']['update'], 1)

        # Artifact registration with dirty PNG -> stripped PNG inline preview + binary pull
        art = self.rt.artifacts.register_bytes(_sample_png_with_metadata(), 'shot.png', peer_id='loop-test', project_id='ue-demo')
        info_resp = client.mcp_rpc({
            'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
            'params': {'name': 'gpu_artifact', 'arguments': {'artifact_id': art['artifact_id'], 'inline_preview': True}},
        })
        content = info_resp['result']['content']
        self.assertEqual(len(content), 2)
        self.assertEqual(content[1]['type'], 'image')

        dl_dir = self.base / 'vm-downloads'
        receipt = client.pull_artifact(art['artifact_id'], str(dl_dir))
        self.assertEqual(receipt['sha256'], art['sha256'])
        self.assertNotIn(b'RTX 5090 D', pathlib.Path(receipt['path']).read_bytes())

    def test_stdio_proxy_subprocess_merges_gpu_transfer(self):
        client_script = pathlib.Path(__file__).resolve().parent.parent / 'client' / 'gpu_mcp_client.py'
        proc = subprocess.Popen(
            [sys.executable, str(client_script), '--url', f'http://127.0.0.1:{self.port}', '--token', self.token, '--workspace', 'ue-demo', '--no-tailnet-check'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            def rpc(obj):
                proc.stdin.write((json.dumps(obj) + '\n').encode('utf-8'))
                proc.stdin.flush()
                return json.loads(proc.stdout.readline())

            r_init = rpc({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {'protocolVersion': '2025-06-18'}})
            self.assertEqual(r_init['result']['serverInfo']['name'], 'gpu-mcp')

            r_list = rpc({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list', 'params': {}})
            names = [t['name'] for t in r_list['result']['tools']]
            self.assertEqual(names, ['gpu_artifact', 'gpu_help', 'gpu_job', 'gpu_run', 'gpu_transfer', 'gpu_workspace'])

            r_push = rpc({
                'jsonrpc': '2.0', 'id': 3, 'method': 'tools/call',
                'params': {'name': 'gpu_transfer', 'arguments': {'action': 'push_dir', 'local_dir': str(self.vm_proj)}},
            })
            self.assertFalse(r_push['result']['isError'])
            payload = json.loads(r_push['result']['content'][0]['text'])
            self.assertEqual(payload['status'], 'applied')
        finally:
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()
            proc.wait(timeout=5)

    def test_admin_api_security_and_state(self):
        conn = http.client.HTTPConnection('127.0.0.1', self.admin_port, timeout=5)
        conn.request('GET', '/api/state')
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

        conn = http.client.HTTPConnection('127.0.0.1', self.admin_port, timeout=5)
        conn.request('GET', '/api/state', headers={'X-Admin-Token': self.server.admin_token})
        resp = conn.getresponse()
        self.assertEqual(resp.status, 200)
        snap = json.loads(resp.read())
        self.assertEqual(snap['version'], '2.0.0')
        self.assertEqual(snap['workspaces'], [])
        conn.close()


if __name__ == '__main__':
    unittest.main()
