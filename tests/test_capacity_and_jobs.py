"""Unit tests for VRAM+RAM aware scheduling and event-driven JobStore."""
import pathlib
import tempfile
import threading
import time
import unittest

from gpu_mcp.capacity import ResourceScheduler
from gpu_mcp.jobs import JobStore


class TestCapacityAndJobs(unittest.TestCase):
    def test_vram_gate_blocks_second_heavy_engine(self):
        # Plenty of RAM (24 GiB free), but only 2 GiB VRAM free -> second Unreal must be rejected!
        sched = ResourceScheduler(
            maximum=4,
            mem_probe=lambda: (24 * 1024**3, 32 * 1024**3, 32 * 1024**3),
            vram_probe=lambda: {'total_mb': 32768, 'used_mb': 30720, 'free_mb': 2048},
        )

        class DummyProc:
            def poll(self):
                return None

        sched.track(('comfyui', 'r1', 'j1'), DummyProc())
        with self.assertRaises(ValueError) as ctx:
            with sched.operation('r2', ('unreal', 'r2', 'p2'), engine='unreal', queue=False):
                pass
        self.assertIn('GPU memory', str(ctx.exception))

        # Archive extraction needs 0 VRAM -> still admitted!
        with sched.operation('r3', ('archive', 'r3', 'p3'), engine='archive', queue=False):
            pass

    def test_job_idempotency_retry_and_instant_wait(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = JobStore(pathlib.Path(tmp))
            j1, created1 = store.create(engine='godot', operation='capture', project_id='p1', arguments={'a': 1}, request_id='a' * 32)
            self.assertTrue(created1)
            # Duplicate request_id with same args while queued returns same job
            j1_dup, created_dup = store.create(engine='godot', operation='capture', project_id='p1', arguments={'a': 1}, request_id='a' * 32)
            self.assertFalse(created_dup)
            self.assertEqual(j1_dup['id'], j1['id'])
            # Different args with same request_id raises ValueError
            with self.assertRaises(ValueError):
                store.create(engine='godot', operation='capture', project_id='p1', arguments={'a': 2}, request_id='a' * 32)

            # Event-driven wait wakes immediately when completed in background
            def finish():
                time.sleep(0.08)
                store.update(j1['id'], status='failed', error='boom')

            threading.Thread(target=finish, daemon=True).start()
            t0 = time.monotonic()
            res = store.wait(j1['id'], max_wait_seconds=10)
            elapsed = time.monotonic() - t0
            self.assertFalse(res['waiting'])
            self.assertEqual(res['job']['status'], 'failed')
            self.assertLess(elapsed, 1.5)

            # Retry failed job with same request_id creates attempt=2
            j2, created2 = store.create(engine='godot', operation='capture', project_id='p1', arguments={'a': 1}, request_id='a' * 32)
            self.assertTrue(created2)
            self.assertEqual(j2['attempt'], 2)
            self.assertEqual(j2['retry_of'], j1['id'])


if __name__ == '__main__':
    unittest.main()
