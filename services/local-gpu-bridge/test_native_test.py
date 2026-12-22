"""Tests for generic offline pytest runner, venv base resolution, and fail-closed isolation."""
import json
import pathlib
import sys
import tempfile
import types
import unittest
import uuid
from unittest.mock import Mock

from native_control import NativeControl
from native_test import resolve_test_python, validate_test_args


class NativeTestRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.project = self.root / 'repo'
        (self.project / 'tests').mkdir(parents=True)
        (self.project / 'tests' / 'test_sample.py').write_text('def test_ok(): assert 1 + 1 == 2\n', encoding='utf-8')
        self.base_py_dir = self.root / 'base_python'
        self.base_py_dir.mkdir()
        (self.base_py_dir / 'python.exe').write_bytes(b'base-exe')
        (self.base_py_dir / 'python-local-gpu.exe').write_bytes(b'base-exe')
        self.venv = self.root / 'my-venv'
        (self.venv / 'Scripts').mkdir(parents=True)
        (self.venv / 'Lib' / 'site-packages').mkdir(parents=True)
        (self.venv / 'Scripts' / 'python.exe').write_bytes(b'launcher-stub')
        (self.venv / 'pyvenv.cfg').write_text(f'home = {self.base_py_dir}\n', encoding='utf-8')

    def test_venv_launcher_resolves_to_base_isolated_binary(self):
        info = resolve_test_python(str(self.venv / 'Scripts' / 'python.exe'))
        self.assertEqual(info['isolated_exe'], (self.base_py_dir / 'python-local-gpu.exe').resolve())
        self.assertEqual(info['venv_root'], self.venv.resolve())
        self.assertEqual(info['site_packages'], (self.venv / 'Lib' / 'site-packages').resolve())

    def test_argument_validation_blocks_path_traversal_and_shell_chars(self):
        proj = {'id': 'repo', 'test_subdir': ''}
        validate_test_args(proj, self.project, {'paths': ['tests/test_sample.py::test_ok'], 'keyword': 'ok and not slow', 'maxfail': 5})
        for bad in (
            {'paths': ['../secret.py']},
            {'paths': ['tests/test_sample.py::bad;rm']},
            {'keyword': 'ok; whoami'},
            {'markers': '$(evil)'},
            {'maxfail': 0},
            {'timeout_seconds': 99999},
            {'extra_flag': True},
        ):
            with self.assertRaises(ValueError):
                validate_test_args(proj, self.project, bad)

    def test_queue_fails_closed_when_disabled_or_firewall_not_ready(self):
        guard = types.SimpleNamespace(ready=Mock(return_value=False), require=Mock(side_effect=ValueError('firewall not ready')))
        cfg = {
            'data_dir': str(self.root / 'data'),
            'native': {
                'projects': [{
                    'id': 'repo',
                    'name': 'Repo',
                    'root': str(self.project),
                    'enabled': True,
                    'allow_tests': False,
                    'test_python': str(self.venv / 'Scripts' / 'python.exe'),
                }],
            },
        }
        control = NativeControl(cfg, guard=guard)
        req = {'project_id': 'repo', 'engine': 'test', 'operation': 'pytest', 'arguments': {}, 'request_id': uuid.uuid4().hex}
        with self.assertRaisesRegex(ValueError, 'disabled'):
            control.queue(req)
        cfg['native']['projects'][0]['allow_tests'] = True
        with self.assertRaisesRegex(ValueError, 'firewall not ready'):
            control.queue(req)
        guard.require.assert_called_with('test-repo')

    def test_offline_runner_enforces_single_process_sandbox_and_redacts_output(self):
        captured = {}

        def fake_factory(args, cwd, log, env=None, process_limit=1, **kw):
            captured['args'] = args
            captured['cwd'] = cwd
            captured['env'] = dict(env or {})
            captured['process_limit'] = process_limit
            spec = json.loads(pathlib.Path(args[3]).read_text(encoding='utf-8'))
            pathlib.Path(spec['report_file']).write_text(
                json.dumps({'passed': 2, 'failed': 0, 'errors': 0, 'skipped': 0, 'xfailed': 0, 'failed_tests': [], 'exit_code': 0}),
                encoding='utf-8',
            )
            log.write_text('2 passed in 0.12s\nram_total_gb: 31.2\nC:\\Users\\Secret\\foo.py\n', encoding='utf-8')
            return types.SimpleNamespace(wait=lambda timeout=None: 0, stop=Mock(), close=Mock())

        guard = types.SimpleNamespace(ready=Mock(return_value=True), require=Mock())
        cfg = {
            'data_dir': str(self.root / 'data'),
            'native': {
                'projects': [{
                    'id': 'repo',
                    'name': 'Repo',
                    'root': str(self.project),
                    'enabled': True,
                    'allow_tests': True,
                    'test_python': str(self.venv / 'Scripts' / 'python.exe'),
                }],
            },
        }
        control = NativeControl(cfg, guard=guard, process_factory=fake_factory)
        control.capacity.probe = lambda: 4
        job = {
            'id': uuid.uuid4().hex,
            'project_id': 'repo',
            'engine': 'test',
            'operation': 'pytest',
            'arguments': {'paths': ['tests/test_sample.py']},
            'status': 'queued',
            'created_at': 1.0,
            'artifacts': [],
        }
        control.jobs[job['id']] = job
        control.run(job)

        self.assertEqual(job['status'], 'succeeded')
        self.assertEqual(captured['process_limit'], 1)
        self.assertEqual(pathlib.Path(captured['args'][0]).name, 'python-local-gpu.exe')
        self.assertEqual(captured['args'][1], '-I')
        self.assertNotIn('HTTP_PROXY', captured['env'])
        self.assertEqual(captured['env']['TZ'], 'UTC')
        self.assertTrue(captured['env']['HOME'].startswith(str(control.root / 'runs')))
        encoded = json.dumps(control.public_job(job))
        self.assertNotIn('31.2', encoded)
        self.assertNotIn('Secret', encoded)
        self.assertEqual(job['result']['passed'], 2)
        self.assertTrue(job['result']['isolated'])

    def test_bridge_cancel_cancels_queued_and_running_test_jobs_in_fifo_order(self):
        import threading
        import time
        from bridge import Bridge

        first_started = threading.Event()
        first_stopped = threading.Event()
        executed = []

        def fake_factory(args, cwd, log, env=None, process_limit=1, **kw):
            spec = json.loads(pathlib.Path(args[3]).read_text(encoding='utf-8'))
            marker = spec['pytest_args'][-1]
            executed.append(marker)
            if marker == 'tests/test_sample.py::first':
                first_started.set()
                def wait(timeout=None):
                    first_stopped.wait(5)
                    return -1
                def stop():
                    first_stopped.set()
                return types.SimpleNamespace(wait=wait, stop=stop, close=Mock())
            pathlib.Path(spec['report_file']).write_text(
                json.dumps({'passed': 1, 'failed': 0, 'errors': 0, 'skipped': 0, 'xfailed': 0, 'failed_tests': [], 'exit_code': 0}),
                encoding='utf-8',
            )
            log.write_text('1 passed in 0.01s\n', encoding='utf-8')
            return types.SimpleNamespace(wait=lambda timeout=None: 0, stop=Mock(), close=Mock())

        guard = types.SimpleNamespace(ready=Mock(return_value=True), require=Mock())
        cfg = {
            'data_dir': str(self.root / 'data2'),
            'native': {
                'projects': [{
                    'id': 'repo',
                    'name': 'Repo',
                    'root': str(self.project),
                    'enabled': True,
                    'allow_tests': True,
                    'test_python': str(self.venv / 'Scripts' / 'python.exe'),
                }],
            },
        }
        bridge = Bridge(cfg)
        bridge.native.capacity.probe = lambda: 4
        bridge.native.guard = guard
        bridge.native.process_factory = fake_factory

        j1 = bridge.native.queue({'project_id': 'repo', 'engine': 'test', 'operation': 'pytest', 'arguments': {'paths': ['tests/test_sample.py::first']}, 'request_id': uuid.uuid4().hex})
        self.assertTrue(first_started.wait(3))
        j2 = bridge.native.queue({'project_id': 'repo', 'engine': 'test', 'operation': 'pytest', 'arguments': {'paths': ['tests/test_sample.py::second']}, 'request_id': uuid.uuid4().hex})
        j3 = bridge.native.queue({'project_id': 'repo', 'engine': 'test', 'operation': 'pytest', 'arguments': {'paths': ['tests/test_sample.py::third']}, 'request_id': uuid.uuid4().hex})

        # Cancel queued j2 and running j1 via Bridge.cancel (same path as MCP cancel_job)
        c2 = bridge.cancel(j2['id'])
        self.assertEqual(c2['status'], 'cancelled')
        c1 = bridge.cancel(j1['id'])
        self.assertEqual(c1['status'], 'cancelled')

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            s3 = bridge.native.job_status(j3['id'])
            if s3['status'] == 'succeeded':
                break
            time.sleep(0.05)
        self.assertEqual(bridge.native.job_status(j3['id'])['status'], 'succeeded')
        self.assertEqual(executed, ['tests/test_sample.py::first', 'tests/test_sample.py::third'])


if __name__ == '__main__':
    unittest.main()
