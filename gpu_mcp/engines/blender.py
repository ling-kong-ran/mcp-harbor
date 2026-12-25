"""Managed persistent Blender daemon per project with auto-detected scripts dir and ArtifactStore."""
import hashlib
import json
import math
import pathlib
import re
import shutil
import threading
import time

from gpu_mcp.config import atomic_write_json
from gpu_mcp.privacy import redact_json, redact_text
from gpu_mcp.process import ManagedProcess
from gpu_mcp.workspace import safe_inside

BLENDER_FIELDS = {
    'scene_info': set(),
    'open': {'path'},
    'save': {'path', 'replace'},
    'import_asset': {'path'},
    'export_asset': {'path', 'replace'},
    'create_primitive': {'kind', 'name', 'location', 'rotation', 'scale'},
    'set_transform': {'name', 'location', 'rotation', 'scale'},
    'set_material': {'name', 'color', 'roughness', 'metallic'},
    'set_camera': {'location', 'target', 'lens'},
    'delete_object': {'name'},
    'render': {'engine', 'width', 'height', 'samples'},
    'viewport_capture': {'width', 'height'},
    'execute_code': {'code', 'parameters', 'timeout_seconds', 'output_paths'},
    'run_script': {'path', 'user_args', 'parameters', 'timeout_seconds', 'output_paths'},
    'batch': {'steps', 'continue_on_error', 'timeout_seconds'},
}

REQUIRED_FIELDS = {
    'open': {'path'}, 'save': {'path'}, 'import_asset': {'path'}, 'export_asset': {'path'},
    'create_primitive': {'kind'}, 'set_transform': {'name'}, 'set_material': {'name', 'color'},
    'set_camera': {'location'}, 'delete_object': {'name'}, 'execute_code': {'code'},
    'run_script': {'path'}, 'batch': {'steps'},
}


def _detect_scripts_dir(exe_path):
    """Auto-discover Blender's <major.minor>/scripts folder instead of hardcoding a version."""
    parent = pathlib.Path(exe_path).resolve().parent
    candidates = []
    for child in parent.iterdir():
        if child.is_dir() and re.fullmatch(r'\d+\.\d+', child.name) and (child / 'scripts').is_dir():
            ver = tuple(int(p) for p in child.name.split('.'))
            candidates.append((ver, child / 'scripts'))
    if candidates:
        candidates.sort(reverse=True)
        return str(candidates[0][1])
    return None


def _needs_scripts(operation, args):
    if operation in ('execute_code', 'run_script'):
        return True
    if operation == 'batch':
        return any(_needs_scripts(s.get('operation'), s.get('arguments') or {}) for s in args.get('steps', []))
    return False


def _mutates_workspace(operation, args):
    if operation in ('save', 'export_asset', 'execute_code', 'run_script'):
        return True
    if operation == 'batch':
        return any(_mutates_workspace(s.get('operation'), s.get('arguments') or {}) for s in args.get('steps', []))
    return False


def _validate_op(operation, args, root):
    fields = BLENDER_FIELDS.get(operation)
    if fields is None:
        raise ValueError(f'Unknown Blender operation "{operation}". Allowed: {", ".join(sorted(BLENDER_FIELDS))}')
    if not isinstance(args, dict):
        raise ValueError('Blender arguments must be a JSON object.')
    extra = set(args) - fields
    if extra:
        raise ValueError(f'Unexpected Blender arguments for {operation}: {", ".join(sorted(extra))}')
    req = REQUIRED_FIELDS.get(operation, set())
    missing = req - set(args)
    if missing:
        raise ValueError(f'Missing required Blender arguments for {operation}: {", ".join(sorted(missing))}')

    if operation == 'batch':
        steps = args['steps']
        if not isinstance(steps, list) or not (1 <= len(steps) <= 32):
            raise ValueError('batch.steps must contain 1..32 operations.')
        for step in steps:
            if not isinstance(step, dict) or step.get('operation') == 'batch':
                raise ValueError('Invalid or nested batch step.')
            _validate_op(step.get('operation'), step.get('arguments') or {}, root)
    if 'path' in args:
        target = safe_inside(root, args['path'])
        if operation in ('open', 'save') and target.suffix.lower() != '.blend':
            raise ValueError('open/save path must end in .blend.')
        if operation == 'run_script' and (target.suffix.lower() != '.py' or not target.is_file()):
            raise ValueError(f'Blender script not found: {args["path"]}')
    if 'output_paths' in args:
        paths = args['output_paths']
        if not isinstance(paths, list) or len(paths) > 32:
            raise ValueError('output_paths must be a list of <= 32 paths.')
        for p in paths:
            safe_inside(root, p)
    if operation == 'execute_code' and (not isinstance(args['code'], str) or not (1 <= len(args['code']) <= 256000)):
        raise ValueError('code must be a non-empty string <= 256 KB.')
    if 'timeout_seconds' in args and (type(args['timeout_seconds']) is not int or not (10 <= args['timeout_seconds'] <= 7200)):
        raise ValueError('timeout_seconds must be 10..7200.')
    for key in ('location', 'rotation', 'scale', 'target'):
        if key in args:
            v = args[key]
            if not isinstance(v, list) or len(v) != 3 or not all(type(x) in (int, float) and math.isfinite(x) and abs(x) <= 1e6 for x in v):
                raise ValueError(f'Invalid 3D vector for {key}.')
    for key, lo, hi in (('width', 64, 4096), ('height', 64, 4096), ('samples', 1, 512)):
        if key in args and (type(args[key]) is not int or not (lo <= args[key] <= hi)):
            raise ValueError(f'{key} must be an integer between {lo} and {hi}.')
    if operation == 'render' and args.get('engine', 'cycles') not in ('cycles', 'eevee'):
        raise ValueError('render engine must be "cycles" or "eevee".')


class BlenderEngine:
    """Async managed Blender coordinator backed by JobStore and ArtifactStore."""

    def __init__(self, config_store, workspaces, jobs, artifacts, scheduler, guard, process_factory=ManagedProcess):
        self.config_store = config_store
        self.workspaces = workspaces
        self.jobs = jobs
        self.artifacts = artifacts
        self.scheduler = scheduler
        self.guard = guard
        self.process_factory = process_factory
        self._lock = threading.RLock()
        self.processes = {}    # resolved_root -> ManagedProcess
        self._active_jobs = {}  # resolved_root -> job_id

    def executable(self):
        with self.config_store.lock:
            return self.config_store.data.get('engines', {}).get('blender_executable', '')

    def status(self):
        exe = self.executable()
        installed = bool(exe) and pathlib.Path(exe).is_file()
        with self._lock:
            running = [p.name for p, proc in self.processes.items() if proc.poll() is None]
        return {
            'engine': 'blender',
            'installed': installed,
            'network_isolated': bool(installed and self.guard.ready('blender')),
            'running': len(running),
        }

    def queue_operation(self, project_id, operation, arguments=None, *, request_id=None, peer=None):
        project, root = self.workspaces.resolve(project_id, peer=peer)
        exe = self.executable()
        if not exe or not pathlib.Path(exe).is_file():
            raise ValueError('blender_executable is not configured locally.')
        self.guard.require('blender')
        args = arguments or {}
        _validate_op(operation, args, root)
        if project.get('read_only') and _mutates_workspace(operation, args):
            raise ValueError('Workspace is read-only; mutating Blender operations are blocked.')
        if _needs_scripts(operation, args) and not project.get('allow_scripts', False):
            raise ValueError('Blender Python scripts (execute_code/run_script) are disabled for this workspace.')

        peer_id = project['peer_id']
        job, created = self.jobs.create(
            engine='blender', operation=operation, project_id=project_id,
            peer_id=peer_id, arguments=args, request_id=request_id,
            max_active=self.scheduler.queue_limit(),
        )
        if not created:
            return self.jobs.public(job)

        ticket = self.scheduler.reserve(root, ('blender', root, project_id))
        self.jobs.register_hooks(job['id'], on_cancel=self._cancel_job)
        threading.Thread(
            target=self._run_job,
            args=(job['id'], peer_id, project_id, root, operation, args, ticket),
            daemon=True,
        ).start()
        return self.jobs.public(job)

    def _ensure_daemon(self, job_id, project_id, root, spool):
        with self._lock:
            proc = self.processes.get(root)
            if proc and proc.poll() is not None:
                proc.close()
                del self.processes[root]
                proc = None
        if proc:
            return proc

        default_out = spool / 'outputs'
        default_out.mkdir(parents=True, exist_ok=True)
        ready = spool / 'ready.json'
        ready.unlink(missing_ok=True)
        for old in spool.glob('*.request.json'):
            old.replace(old.with_suffix('.abandoned'))
        atomic_write_json(spool / 'settings.json', {
            'project': str(root),
            'spool': str(spool),
            'outputs': str(default_out),
        })
        exe = self.executable()
        worker = pathlib.Path(__file__).with_name('blender_worker.py')
        cmd = [exe, '--factory-startup', '--disable-autoexec', '--python', str(worker), '--', str(spool / 'settings.json')]
        env = {}
        scripts_dir = _detect_scripts_dir(exe)
        if scripts_dir:
            env['BLENDER_SYSTEM_SCRIPTS'] = scripts_dir
        proc = self.process_factory(cmd, root, spool / 'blender.log', env)
        with self._lock:
            self.processes[root] = proc
        self.scheduler.track(('blender', root, project_id), proc)

        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if self.jobs.is_cancelled(job_id):
                proc.stop()
                raise ValueError('Blender task cancelled during startup.')
            if ready.is_file():
                return proc
            if proc.poll() is not None:
                raise ValueError('Managed Blender exited unexpectedly during startup.')
            time.sleep(0.1)
        proc.stop()
        raise ValueError('Managed Blender startup timed out.')

    def _run_job(self, job_id, peer_id, project_id, root, operation, args, ticket):
        out_dir = None
        try:
            with self.scheduler.operation(
                root, ('blender', root, project_id), engine='blender', queue=True,
                cancelled=lambda: self.jobs.is_cancelled(job_id),
                ticket=ticket,
                on_wait=lambda msg: self.jobs.update(job_id, message=msg),
            ):
                with self._lock:
                    self._active_jobs[root] = job_id
                try:
                    self.jobs.update(job_id, status='running', message=None)
                    spool = self.config_store.data_dir / 'blender-spool' / hashlib.sha256(str(root).encode()).hexdigest()[:16]
                    out_dir = self.config_store.data_dir / 'blender-out' / job_id
                    spool.mkdir(parents=True, exist_ok=True)
                    out_dir.mkdir(parents=True, exist_ok=True)

                    proc = self._ensure_daemon(job_id, project_id, root, spool)
                    atomic_write_json(spool / f'{job_id}.request.json', {
                        'command': operation,
                        'arguments': args,
                        'output_dir': str(out_dir),
                    })
                    resp_file = spool / f'{job_id}.response.json'
                    prog_file = spool / f'{job_id}.progress.json'
                    timeout = args.get('timeout_seconds', 1800 if operation in ('execute_code', 'run_script', 'batch') else 240)
                    deadline = time.monotonic() + timeout

                    while time.monotonic() < deadline:
                        if self.jobs.is_cancelled(job_id):
                            return
                        if resp_file.is_file():
                            break
                        if proc.poll() is not None:
                            raise ValueError('Managed Blender process terminated unexpectedly.')
                        if prog_file.is_file():
                            try:
                                prog = json.loads(prog_file.read_text(encoding='utf-8'))
                                self.jobs.update(job_id, progress=redact_json(prog))
                            except (OSError, ValueError):
                                pass
                        time.sleep(0.1)
                    else:
                        proc.stop()
                        raise ValueError(f'Blender operation timed out after {timeout}s.')

                    payload = json.loads(resp_file.read_text(encoding='utf-8'))
                    resp_file.unlink(missing_ok=True)
                    prog_file.unlink(missing_ok=True)

                    if not payload.get('ok'):
                        diag = redact_json(payload.get('diagnostic') or {})
                        msg = diag.get('message') or payload.get('error') or 'Blender operation failed.'
                        self.jobs.update(job_id, status='failed', error=redact_text(str(msg)), result={'diagnostic': diag})
                        return

                    res = redact_json(payload.get('result') or {})
                    raw_names = list(res.pop('artifacts', []) or [])
                    if res.get('artifact'):
                        raw_names.append(res.pop('artifact'))
                    arts = []
                    for idx, fname in enumerate(raw_names):
                        fpath = out_dir / fname
                        if fpath.is_file() and not fpath.is_symlink():
                            art = self.artifacts.register_file(
                                fpath, f'blender-{idx}{fpath.suffix.lower()}',
                                peer_id=peer_id, project_id=project_id, job_id=job_id, strip_png=True,
                            )
                            arts.append(art)

                    shutil.rmtree(out_dir, ignore_errors=True)
                    failed = res.get('executed') is False or res.get('partial_success') is True
                    if failed:
                        diag = res.get('diagnostic') or {}
                        err_msg = diag.get('message') or 'Blender script/batch reported failure.'
                        self.jobs.update(job_id, status='failed', error=redact_text(str(err_msg)), result=res, artifacts=arts)
                    else:
                        self.jobs.update(job_id, status='succeeded', result=res, artifacts=arts)
                finally:
                    with self._lock:
                        if self._active_jobs.get(root) == job_id:
                            self._active_jobs.pop(root, None)
        except Exception as exc:
            self.jobs.update(job_id, status='failed', error=redact_text(str(exc)))
        finally:
            if out_dir and out_dir.exists():
                shutil.rmtree(out_dir, ignore_errors=True)
            self.scheduler.release_ticket(root, ticket)

    def _cancel_job(self, job_id):
        proc = None
        with self._lock:
            for root_key, active_jid in list(self._active_jobs.items()):
                if active_jid == job_id:
                    self._active_jobs.pop(root_key, None)
                    proc = self.processes.pop(root_key, None)
                    break
        if proc:
            proc.stop()
            proc.close()

    def session_action(self, action, *, project_id=None, job_id=None, peer=None):
        peer_id = self.workspaces._peer_ns(peer)
        if action == 'tasks':
            if project_id:
                self.workspaces.resolve(project_id, peer=peer)
            return {'jobs': self.jobs.list_recent(engine='blender', project_id=project_id, peer_id=peer_id, limit=50)}
        if action == 'cancel':
            if not job_id:
                raise ValueError('job_id is required for action="cancel".')
            return self.jobs.cancel(job_id, peer_id=peer_id)
        if action == 'stop':
            if project_id is not None:
                _, root = self.workspaces.resolve(project_id, peer=peer)
            else:
                peer_dir = (self.workspaces.base_dir / peer_id).resolve()
                with self._lock:
                    running = [r for r, p in self.processes.items() if p.poll() is None and r.parent == peer_dir]
                if not running:
                    return {'stopped': True, 'workspace_id': None}
                if len(running) > 1:
                    raise ValueError('Multiple Blender instances running; specify workspace_id.')
                root = running[0]
            with self.scheduler.operation(root, busy_timeout=30):
                with self._lock:
                    proc = self.processes.pop(root, None)
                if proc:
                    proc.stop()
                    proc.close()
            return {'stopped': True, 'workspace_id': root.name}
        raise ValueError('action must be "tasks", "cancel", or "stop".')

    def reap(self):
        with self._lock:
            for pid, proc in list(self.processes.items()):
                if proc.poll() is not None:
                    proc.close()
                    del self.processes[pid]

    def stop_all(self):
        with self._lock:
            procs = list(self.processes.values())
            self.processes.clear()
        for proc in procs:
            try:
                proc.stop()
                proc.close()
            except Exception:
                pass
