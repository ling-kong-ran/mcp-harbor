"""Unit tests for peer-isolated ephemeral workspaces, auto engine discovery, and CAS sync."""
import hashlib
import io
import pathlib
import tempfile
import unittest
import zipfile

from gpu_mcp.capacity import ResourceScheduler
from gpu_mcp.config import ConfigStore
from gpu_mcp.sync import SyncManager
from gpu_mcp.workspace import WorkspaceManager, find_engine_subdir


class TestSyncAndWorkspace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = pathlib.Path(self.tmp.name)
        cfg_path = self.base / 'config.json'
        self.store = ConfigStore(cfg_path)
        self.store.data['data_dir'] = str(self.base / 'data')
        self.sched = ResourceScheduler(
            maximum=2,
            mem_probe=lambda: (16 * 1024**3, 32 * 1024**3, 32 * 1024**3),
            vram_probe=lambda: {'total_mb': 32000, 'used_mb': 1000, 'free_mb': 31000},
        )
        self.ws = WorkspaceManager(self.store, self.sched)
        self.sync = SyncManager(self.store.data_dir, self.ws, self.sched)
        self.peer_a = {'id': 'win11-vm', 'allow_scripts': True}
        self.peer_b = {'id': 'vps-ts', 'allow_scripts': False}

    def tearDown(self):
        self.tmp.cleanup()

    def test_zero_preconfig_incremental_sync_and_cache_preservation(self):
        # Workspace 'demo' is NEVER pre-registered on host — auto-created on first sync!
        f1 = b'hello godot scene'
        f2 = b'binary mesh payload' * 500
        h1 = hashlib.sha256(f1).hexdigest()
        h2 = hashlib.sha256(f2).hexdigest()

        plan1 = self.sync.create_plan('demo', [
            {'path': 'client/project.godot', 'sha256': h1, 'bytes': len(f1)},
            {'path': 'assets/hero.glb', 'sha256': h2, 'bytes': len(f2)},
        ], peer=self.peer_a)
        self.assertEqual(set(plan1['missing_blobs']), {h1, h2})
        self.assertEqual(plan1['stats'], {'same': 0, 'add': 2, 'update': 0, 'delete': 0})

        self.assertTrue(self.sync.put_blob(h1, io.BytesIO(f1), len(f1), peer=self.peer_a, plan_id=plan1['plan_id'])['complete'])
        mid = len(f2) // 2
        self.assertFalse(self.sync.put_blob(h2, io.BytesIO(f2[:mid]), mid, offset=0, total_size=len(f2), peer=self.peer_a, plan_id=plan1['plan_id'])['complete'])
        self.assertTrue(self.sync.put_blob(h2, io.BytesIO(f2[mid:]), len(f2) - mid, offset=mid, total_size=len(f2), peer=self.peer_a, plan_id=plan1['plan_id'])['complete'])

        c1 = self.sync.commit_plan(plan1['plan_id'], peer=self.peer_a)
        self.assertEqual(c1['status'], 'applied')

        _, ws_root = self.ws.ensure('demo', peer=self.peer_a)
        # Auto-discover Godot project inside subfolder without any host project config!
        found_dir, found_rel = find_engine_subdir(ws_root, 'godot')
        self.assertEqual(found_rel, 'client')
        self.assertEqual(found_dir, ws_root / 'client')

        # Create protected engine cache inside workspace
        cache_dir = ws_root / 'Intermediate'
        cache_dir.mkdir()
        (cache_dir / 'keep.bin').write_bytes(b'cached-shader')

        # Second sync: modify 1 file, remove hero.glb via delete_missing=True
        f1_new = b'updated godot v2'
        h1_new = hashlib.sha256(f1_new).hexdigest()
        plan2 = self.sync.create_plan('demo', [
            {'path': 'client/project.godot', 'sha256': h1_new, 'bytes': len(f1_new)},
        ], delete_missing=True, peer=self.peer_a)
        self.assertEqual(plan2['missing_blobs'], [h1_new])
        self.assertEqual(plan2['stats'], {'same': 0, 'add': 0, 'update': 1, 'delete': 1})
        self.sync.put_blob(h1_new, io.BytesIO(f1_new), len(f1_new), peer=self.peer_a, plan_id=plan2['plan_id'])
        self.sync.commit_plan(plan2['plan_id'], peer=self.peer_a)

        self.assertEqual((ws_root / 'client/project.godot').read_bytes(), f1_new)
        self.assertFalse((ws_root / 'assets/hero.glb').exists())
        self.assertTrue((cache_dir / 'keep.bin').is_file())

    def test_peer_workspace_isolation(self):
        self.ws.write_text_files('shared-name', [{'path': 'secret.txt', 'content': 'from-vm'}], peer=self.peer_a)
        self.ws.write_text_files('shared-name', [{'path': 'secret.txt', 'content': 'from-vps'}], peer=self.peer_b)

        ra = self.ws.read_text_file('shared-name', 'secret.txt', peer=self.peer_a)
        rb = self.ws.read_text_file('shared-name', 'secret.txt', peer=self.peer_b)
        self.assertEqual(ra['text'], 'from-vm')
        self.assertEqual(rb['text'], 'from-vps')

        # Deleting peer_a's workspace does NOT touch peer_b's!
        self.ws.delete_workspace('shared-name', peer=self.peer_a)
        self.assertEqual(self.ws.read_text_file('shared-name', 'secret.txt', peer=self.peer_b)['text'], 'from-vps')

    def test_inline_write_read_redaction_and_traversal_block(self):
        self.ws.write_text_files('demo', [
            {'path': 'scripts/a.gd', 'content': 'print("RTX 5090 D on 10.203.73.1")'},
        ], peer=self.peer_a)
        rd = self.ws.read_text_file('demo', 'scripts/a.gd', peer=self.peer_a)
        self.assertNotIn('5090', rd['text'])
        self.assertNotIn('10.203.73.1', rd['text'])
        self.assertEqual(rd['sha256'], hashlib.sha256(rd['text'].encode('utf-8')).hexdigest())

        with self.assertRaises(ValueError):
            self.ws.write_text_files('demo', [{'path': '../escape.txt', 'content': 'no'}], peer=self.peer_a)
        with self.assertRaises(ValueError):
            self.ws.write_text_files('demo', [{'path': 'evil.exe', 'content': 'no'}], peer=self.peer_a)
        with self.assertRaises(ValueError):
            self.ws.write_text_files('demo', [{'path': '.env', 'content': 'SECRET=1'}], peer=self.peer_a)

    def test_zip_extract_in_ephemeral_workspace(self):
        _, root = self.ws.ensure('archive-test', peer=self.peer_a)
        zpath = root / 'bundle.zip'
        with zipfile.ZipFile(zpath, 'w') as zf:
            zf.writestr('pkg/hello.txt', 'hi there')
        res = self.ws.extract_archive('archive-test', 'bundle.zip', 'unpacked', strip_components=1, peer=self.peer_a)
        self.assertEqual(res['files'], 1)
        self.assertEqual((root / 'unpacked/hello.txt').read_text(encoding='utf-8'), 'hi there')


if __name__ == '__main__':
    unittest.main()
