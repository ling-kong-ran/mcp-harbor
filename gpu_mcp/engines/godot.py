"""Generic Godot Engine adapter: hardware GPU scene capture and project GDScript runner."""
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import threading
import time

from gpu_mcp.config import atomic_write_json
from gpu_mcp.privacy import redact_text
from gpu_mcp.process import ManagedProcess
from gpu_mcp.workspace import DENY_PARTS, find_engine_subdir, safe_inside, sha256_file

ARTIFACT_EXTS = frozenset({'.png', '.jpg', '.jpeg', '.webp', '.glb', '.gltf', '.blend', '.mp4', '.webm', '.wav', '.ogg', '.json'})
GDSCRIPT_REF_RE = re.compile(r'(?:type\s*=\s*"GDScript"|res://[^"\r\n]+\.gd\b|\.gd")', re.I)


def _ensure_no_gdscript(client_dir):
    """Fail-closed check rejecting scripts or unscannable/binary scenes when allow_scripts=False."""
    root = pathlib.Path(client_dir).resolve()
    scanned_text = 0
    for cur_str, dirs, files in os.walk(root, followlinks=False):
        cur = pathlib.Path(cur_str)
        dirs[:] = [
            d for d in sorted(dirs)
            if d.lower() not in DENY_PARTS and not (cur / d).is_symlink()
        ]
        for fname in sorted(files):
            fp = cur / fname
            if fp.is_symlink():
                continue
            low = fname.lower()
            if low.endswith(('.gd', '.cs', '.gdextension', '.scn', '.res')):
                raise ValueError(
                    'Godot workspace contains script or binary scene/resource files (.gd/.cs/.gdextension/.scn/.res), '
                    'which require allow_scripts=true for this peer.'
                )
            if low in ('project.godot',) or low.endswith(('.tscn', '.tres')):
                scanned_text += 1
                if scanned_text > 1000:
                    raise ValueError('Godot workspace has too many scene/resource files to verify script-free capture.')
                try:
                    if fp.stat().st_size > 4 * 1024 * 1024:
                        raise ValueError(f'Godot scene/resource file exceeds 4 MiB verification limit ({fname}); enable allow_scripts=true.')
                    text = fp.read_text(encoding='utf-8-sig', errors='replace')
                except OSError:
                    raise ValueError(f'Could not verify Godot scene/resource file ({fname}) for script-free capture.') from None
                if low == 'project.godot':
                    if re.search(r'(?ms)^\[autoload\]\s*\n\s*[^\[\s;#]', text) or re.search(r'\.gd\b|main_loop_type\s*=', text, re.I):
                        raise ValueError('project.godot enables autoload or script hooks, which require allow_scripts=true for this peer.')
                elif GDSCRIPT_REF_RE.search(text):
                    raise ValueError('Godot scene/resource references GDScript, which requires allow_scripts=true for this peer.')


def _validate_user_args(value):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 256 or any(not isinstance(s, str) or len(s) > 8192 or '\0' in s for s in value):
        raise ValueError('user_args must be a list of <= 256 strings.')
    return value


class GodotEngine:
    """Async Godot scene capture & script execution backed by JobStore and ArtifactStore."""

    def __init__(self, config_store, workspaces, jobs, artifacts, scheduler, guard, process_factory=ManagedProcess):
        self.config_store = config_store
        self.workspaces = workspaces
        self.jobs = jobs
        self.artifacts = artifacts
        self.scheduler = scheduler
        self.guard = guard
        self.process_factory = process_factory
        self._lock = threading.RLock()
        self._running = {}  # job_id -> ManagedProcess

    def executable(self):
        with self.config_store.lock:
            return self.config_store.data.get('engines', {}).get('godot_executable', '')

    def status(self):
        exe = self.executable()
        installed = bool(exe) and pathlib.Path(exe).is_file()
        with self._lock:
            active = sum(1 for p in self._running.values() if p.poll() is None)
        return {
            'engine': 'godot',
            'installed': installed,
            'network_isolated': bool(installed and self.guard.ready('godot')),
            'running': active,
        }

    def _import_assets(self, client_dir, run_dir):
        if not (client_dir / 'project.godot').is_file():
            return
        exe = self.executable()
        proc = self.process_factory(
            [exe, '--headless', '--editor', '--path', str(client_dir), '--import', '--quit', '--recovery-mode'],
            client_dir,
            run_dir / 'import.log',
        )
        try:
            code = proc.wait(timeout=300)
            if code:
                raise ValueError('Godot asset import failed.')
        except subprocess.TimeoutExpired:
            proc.stop()
            raise ValueError('Godot asset import timed out.') from None
        finally:
            proc.close()

    def queue_capture(self, project_id, *, scene='scenes/main.tscn', width=1280, height=720,
                      wait_seconds=3.0, renderer='forward_plus', project_subdir=None,
                      user_args=None, request_id=None, peer=None):
        project, root = self.workspaces.resolve(project_id, peer=peer)
        if project.get('read_only'):
            raise ValueError('Workspace is read-only; Godot capture requires a writable workspace for asset import.')
        exe = self.executable()
        if not exe or not pathlib.Path(exe).is_file():
            raise ValueError('godot_executable is not configured locally.')
        self.guard.require('godot')

        client_dir, sub = find_engine_subdir(root, 'godot', project_subdir)
        scene_file = safe_inside(client_dir, scene)
        if scene_file.suffix != '.tscn' or not scene_file.is_file():
            raise ValueError(f'Godot scene not found: {scene}')
        if not project.get('allow_scripts', False):
            _ensure_no_gdscript(client_dir)
        if type(width) is not int or not (64 <= width <= 4096) or type(height) is not int or not (64 <= height <= 4096):
            raise ValueError('width and height must be integers between 64 and 4096.')
        if type(wait_seconds) not in (int, float) or not math.isfinite(wait_seconds) or not (0.1 <= wait_seconds <= 60):
            raise ValueError('wait_seconds must be between 0.1 and 60.')
        if renderer not in ('forward_plus', 'mobile', 'gl_compatibility'):
            raise ValueError('renderer must be forward_plus, mobile, or gl_compatibility.')
        uargs = _validate_user_args(user_args)

        peer_id = project['peer_id']
        args = {
            'scene': scene, 'width': width, 'height': height,
            'wait_seconds': wait_seconds, 'renderer': renderer,
            'project_subdir': sub, 'user_args': uargs,
        }
        job, created = self.jobs.create(
            engine='godot', operation='capture', project_id=project_id,
            peer_id=peer_id, arguments=args, request_id=request_id,
            max_active=self.scheduler.queue_limit(),
        )
        if not created:
            return self.jobs.public(job)

        ticket = self.scheduler.reserve(root, ('godot', root, project_id))
        self.jobs.register_hooks(job['id'], on_cancel=self._cancel_job)
        threading.Thread(
            target=self._run_capture,
            args=(job['id'], peer_id, project_id, root, client_dir, args, ticket),
            daemon=True,
        ).start()
        return self.jobs.public(job)

    def _run_capture(self, job_id, peer_id, project_id, root, client_dir, args, ticket):
        run_dir = None
        try:
            with self.scheduler.operation(
                root, ('godot', root, job_id), engine='godot', queue=True,
                cancelled=lambda: self.jobs.is_cancelled(job_id),
                ticket=ticket,
                on_wait=lambda msg: self.jobs.update(job_id, message=msg),
            ):
                self.jobs.update(job_id, status='running', message=None)
                run_dir = self.config_store.data_dir / 'runs' / job_id
                run_dir.mkdir(parents=True, exist_ok=True)
                out_png = run_dir / 'capture.png'
                atomic_write_json(run_dir / 'capture.json', {
                    'scene': args['scene'],
                    'width': args['width'],
                    'height': args['height'],
                    'wait_seconds': args['wait_seconds'],
                    'output': str(out_png),
                })
                self._import_assets(client_dir, run_dir)
                script = pathlib.Path(__file__).with_name('godot_capture.gd')
                cmd = [
                    self.executable(),
                    '--path', str(client_dir),
                    '--audio-driver', 'Dummy',
                    '--rendering-method', args['renderer'],
                    '--position', '-32000,-32000',
                    '--script', str(script),
                    '--', str(run_dir / 'capture.json'), *args['user_args'],
                ]
                proc = self.process_factory(cmd, client_dir, run_dir / 'godot.log')
                with self._lock:
                    self._running[job_id] = proc
                try:
                    code = proc.wait(timeout=240)
                except subprocess.TimeoutExpired:
                    proc.stop()
                    raise ValueError('Godot scene capture timed out after 240s.') from None
                finally:
                    with self._lock:
                        self._running.pop(job_id, None)
                    proc.close()

                if self.jobs.is_cancelled(job_id):
                    return
                if code != 0 or not out_png.is_file():
                    tail = self._read_log_tail(run_dir / 'godot.log')
                    raise ValueError(f'Godot capture failed (exit {code}). {tail}'.strip())
                art = self.artifacts.register_file(
                    out_png, 'godot-capture.png',
                    peer_id=peer_id, project_id=project_id, job_id=job_id, strip_png=True,
                )
                shutil.rmtree(run_dir, ignore_errors=True)
                self.jobs.update(
                    job_id,
                    status='succeeded',
                    result={'captured': True, 'hardware_render': True},
                    artifacts=[art],
                )
        except Exception as exc:
            self.jobs.update(job_id, status='failed', error=redact_text(str(exc)))
        finally:
            if run_dir and run_dir.exists():
                shutil.rmtree(run_dir, ignore_errors=True)
            self.scheduler.release_ticket(root, ticket)

    def queue_script(self, project_id, script, *, project_subdir=None, headless=False,
                     user_args=None, output_paths=None, timeout_seconds=600,
                     request_id=None, peer=None):
        project, root = self.workspaces.resolve(project_id, peer=peer)
        if project.get('read_only'):
            raise ValueError('Workspace is read-only; Godot script execution is blocked.')
        if not project.get('allow_scripts', False):
            raise ValueError('Project script execution is disabled for this workspace.')
        exe = self.executable()
        if not exe or not pathlib.Path(exe).is_file():
            raise ValueError('godot_executable is not configured locally.')
        self.guard.require('godot')

        work_dir, sub = find_engine_subdir(root, 'godot', project_subdir)
        script_file = safe_inside(root, script)
        if not script_file.is_file() and sub:
            candidate = safe_inside(work_dir, script)
            if candidate.is_file():
                script_file = candidate
        if script_file.suffix != '.gd' or not script_file.is_file():
            raise ValueError(f'Godot script not found: {script}')
        if type(timeout_seconds) is not int or not (10 <= timeout_seconds <= 3600):
            raise ValueError('timeout_seconds must be 10..3600.')
        if type(headless) is not bool:
            raise ValueError('headless must be boolean.')
        uargs = _validate_user_args(user_args)
        out_paths = output_paths or []
        if not isinstance(out_paths, list) or len(out_paths) > 32:
            raise ValueError('output_paths must be a list of <= 32 relative paths.')
        for p in out_paths:
            safe_inside(root, p)

        peer_id = project['peer_id']
        args = {
            'script': script, 'project_subdir': sub, 'headless': headless,
            'user_args': uargs, 'output_paths': out_paths, 'timeout_seconds': timeout_seconds,
        }
        job, created = self.jobs.create(
            engine='godot', operation='script', project_id=project_id,
            peer_id=peer_id, arguments=args, request_id=request_id,
            max_active=self.scheduler.queue_limit(),
        )
        if not created:
            return self.jobs.public(job)

        ticket = self.scheduler.reserve(root, ('godot', root, project_id))
        self.jobs.register_hooks(job['id'], on_cancel=self._cancel_job)
        threading.Thread(
            target=self._run_script,
            args=(job['id'], peer_id, project_id, root, work_dir, script_file, args, ticket),
            daemon=True,
        ).start()
        return self.jobs.public(job)

    def _run_script(self, job_id, peer_id, project_id, root, work_dir, script_file, args, ticket):
        run_dir = None
        try:
            with self.scheduler.operation(
                root, ('godot', root, job_id), engine='godot', queue=True,
                cancelled=lambda: self.jobs.is_cancelled(job_id),
                ticket=ticket,
                on_wait=lambda msg: self.jobs.update(job_id, message=msg),
            ):
                self.jobs.update(job_id, status='running', message=None)
                run_dir = self.config_store.data_dir / 'runs' / job_id
                run_dir.mkdir(parents=True, exist_ok=True)
                self._import_assets(work_dir, run_dir)

                def scan_outputs():
                    found = []
                    for rel in args['output_paths']:
                        p = safe_inside(root, rel)
                        if p.is_file() and p.suffix.lower() in ARTIFACT_EXTS:
                            found.append(p)
                        elif p.is_dir():
                            for f in p.rglob('*'):
                                if f.is_file() and f.suffix.lower() in ARTIFACT_EXTS:
                                    found.append(f)
                                    if len(found) >= 500:
                                        break
                    return sorted(set(found))

                before = {f: (f.stat().st_mtime_ns, f.stat().st_size, sha256_file(f)) for f in scan_outputs()}
                cmd = [self.executable()]
                if args['headless']:
                    cmd.append('--headless')
                cmd += ['--path', str(work_dir), '--audio-driver', 'Dummy', '--position', '-32000,-32000', '--script', str(script_file), '--', *args['user_args']]

                proc = self.process_factory(cmd, work_dir, run_dir / 'godot.log')
                with self._lock:
                    self._running[job_id] = proc
                timed_out = False
                try:
                    code = proc.wait(timeout=args['timeout_seconds'])
                except subprocess.TimeoutExpired:
                    timed_out = True
                    proc.stop()
                    code = -1
                finally:
                    with self._lock:
                        self._running.pop(job_id, None)
                    proc.close()

                if self.jobs.is_cancelled(job_id):
                    return
                arts = []
                for f in scan_outputs():
                    sig = (f.stat().st_mtime_ns, f.stat().st_size, sha256_file(f))
                    if before.get(f) == sig:
                        continue
                    rel_name = f.relative_to(root).as_posix()
                    arts.append(self.artifacts.register_file(
                        f, rel_name, peer_id=peer_id, project_id=project_id, job_id=job_id, strip_png=True,
                    ))

                tail = self._read_log_tail(run_dir / 'godot.log')
                shutil.rmtree(run_dir, ignore_errors=True)
                if timed_out or code != 0:
                    self.jobs.update(
                        job_id,
                        status='failed',
                        error=f'Godot script {"timed out" if timed_out else f"exited with code {code}"}.',
                        result={'exit_code': code, 'timed_out': timed_out, 'output_tail': tail, 'artifact_count': len(arts)},
                        artifacts=arts,
                    )
                else:
                    self.jobs.update(
                        job_id,
                        status='succeeded',
                        result={'exit_code': 0, 'output_tail': tail, 'artifact_count': len(arts)},
                        artifacts=arts,
                    )
        except Exception as exc:
            self.jobs.update(job_id, status='failed', error=redact_text(str(exc)))
        finally:
            if run_dir and run_dir.exists():
                shutil.rmtree(run_dir, ignore_errors=True)
            self.scheduler.release_ticket(root, ticket)

    def _cancel_job(self, job_id):
        with self._lock:
            proc = self._running.pop(job_id, None)
        if proc:
            proc.stop()
            proc.close()

    @staticmethod
    def _read_log_tail(log_path, max_chars=4000):
        try:
            text = log_path.read_text(encoding='utf-8', errors='replace')
            return redact_text(text[-max_chars:])
        except OSError:
            return ''
