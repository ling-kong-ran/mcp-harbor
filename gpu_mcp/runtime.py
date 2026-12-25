"""Single unified GPU MCP v2 host runtime coordinating all 7 engines and maintenance."""
import logging
import os
import pathlib
import subprocess
import threading
import time

from gpu_mcp.capacity import ResourceScheduler
from gpu_mcp.config import ConfigStore, ENGINE_PATH_KEYS
from gpu_mcp.engines.blender import BlenderEngine
from gpu_mcp.engines.comfyui import ComfyEngine
from gpu_mcp.engines.godot import GodotEngine
from gpu_mcp.engines.sandbox_runner import SandboxEngine, resolve_python_runtime
from gpu_mcp.engines.unity import UnityEngine
from gpu_mcp.engines.unreal import UnrealEngine
from gpu_mcp.engines.vroid import VroidEngine
from gpu_mcp.fingerprint import register_host_paths, set_active_device_profile
from gpu_mcp.jobs import ArtifactStore, JobStore
from gpu_mcp.network import PeerAuthenticator, TailscaleCache
from gpu_mcp.process import EgressGuard, ManagedProcess
from gpu_mcp.sandbox import _is_unsafe_acl_dir, _windows_has_appcontainer_rx, ensure_windows_runtime_rx
from gpu_mcp.sync import SyncManager
from gpu_mcp.workspace import WorkspaceManager


class GpuMcpRuntime:
    """Single source of truth for all state, engines, sync, jobs, and artifacts."""

    def __init__(self, config_path=None, *, process_factory=ManagedProcess):
        self.config_store = ConfigStore(config_path)
        self.ts_cache = TailscaleCache(ttl_seconds=30.0)
        self.authenticator = PeerAuthenticator(self.config_store, self.ts_cache)
        with self.config_store.lock:
            max_conc = self.config_store.data.get('engines', {}).get('render_concurrency')
        self.scheduler = ResourceScheduler(maximum=max_conc)
        self.guard = EgressGuard(self.config_store, ttl_seconds=60.0)
        self.workspaces = WorkspaceManager(self.config_store, self.scheduler)
        self.sync = SyncManager(self.config_store.data_dir, self.workspaces, self.scheduler)
        self.jobs = JobStore(self.config_store.data_dir)
        self.artifacts = ArtifactStore(self.config_store.data_dir)

        self.comfy = ComfyEngine(self.config_store, self.jobs, self.artifacts, self.scheduler)
        self.unreal = UnrealEngine(self.config_store, self.workspaces, self.scheduler, self.guard, process_factory)
        self.godot = GodotEngine(self.config_store, self.workspaces, self.jobs, self.artifacts, self.scheduler, self.guard, process_factory)
        self.blender = BlenderEngine(self.config_store, self.workspaces, self.jobs, self.artifacts, self.scheduler, self.guard, process_factory)
        self.unity = UnityEngine(self.config_store, self.workspaces, self.artifacts, self.scheduler, self.guard, process_factory)
        self.vroid = VroidEngine(self.config_store, self.workspaces, self.artifacts, self.scheduler, self.guard, process_factory)
        self.sandbox = SandboxEngine(self.config_store, self.workspaces, self.jobs, self.artifacts, self.scheduler)

        self._stop_event = threading.Event()
        self._maint_thread = None
        self._privacy_lock = threading.Lock()
        self.privacy_setup = {'status': 'idle', 'message': ''}
        self.sync_fingerprint_protection()

    def sync_fingerprint_protection(self):
        """Register host paths into the in-memory vault and activate the configured device persona."""
        with self.config_store.lock:
            cfg = self.config_store.data
            paths = [self.config_store.path.parent, self.config_store.data_dir]
            eng = cfg.get('engines') or {}
            for k in ENGINE_PATH_KEYS:
                v = eng.get(k)
                if v:
                    paths.append(pathlib.Path(v).parent)
            for d in cfg.get('allowed_dirs') or []:
                if isinstance(d, dict) and d.get('path'):
                    paths.append(d['path'])
            profile = cfg.get('device_profile')
        register_host_paths(paths)
        if isinstance(profile, dict):
            set_active_device_profile(profile)

    def start_background(self):
        try:
            threading.Thread(target=self.comfy.maybe_autostart, name='comfy-autostart', daemon=True).start()
        except Exception:
            logging.exception('ComfyUI autostart failed')
        try:
            threading.Thread(target=self.ensure_default_privacy, name='gpumcp-privacy-auto', daemon=True).start()
        except Exception:
            logging.exception('Auto privacy setup failed')
        self._maint_thread = threading.Thread(target=self._maintenance_loop, name='gpumcp-maint', daemon=True)
        self._maint_thread.start()

    def any_unisolated_engines(self):
        if os.name != 'nt':
            return False
        for eng in ('unreal', 'godot', 'blender', 'unity', 'unity-cli', 'vroid'):
            exe, _ = self.guard._resolve_executable(eng)
            if exe is not None and exe.is_file() and not self.guard.ready(eng):
                return True
        # Ensure sandbox Python runtime is readable by AppContainer: try non-elevated grant first (zero UAC
        # for user-owned Python/uv/conda); only require UAC when an admin-owned dir needs elevation.
        try:
            with self.config_store.lock:
                py_cfg = (self.config_store.data.get('engines', {}).get('sandbox_python') or '').strip()
            rt = resolve_python_runtime(py_cfg)
            for rdir in rt.get('runtime_dirs') or ():
                if not _is_unsafe_acl_dir(rdir) and not _windows_has_appcontainer_rx(rdir, 'S-1-15-2-1'):
                    if not ensure_windows_runtime_rx(rdir):
                        return True
        except ValueError:
            pass
        return False

    def ensure_default_privacy(self):
        if os.name != 'nt':
            return {'status': 'unsupported', 'message': ''}
        with self.config_store.lock:
            eng = self.config_store.data.get('engines', {})
            req = bool(eng.get('require_firewall', True))
            auto = bool(eng.get('auto_setup_privacy', True))
        if not req or not auto:
            return {'status': 'skipped', 'message': ''}
        if self.any_unisolated_engines():
            return self.trigger_privacy_setup()
        return {'status': 'ready', 'message': 'All configured engines are isolated.'}

    def _maintenance_loop(self):
        next_prune = time.monotonic() + 600
        while not self._stop_event.wait(30.0):
            try:
                self.unreal.reap()
                self.unity.reap()
                self.blender.reap()
                self.vroid.reap()
                if time.monotonic() >= next_prune:
                    self.sync.prune_old_blobs()
                    self.artifacts.prune_old()
                    self.jobs.prune_old()
                    self.workspaces.prune_idle()
                    self.workspaces.prune_filtered_downloads()
                    self._prune_ephemeral_dirs()
                    next_prune = time.monotonic() + 3600
            except Exception:
                logging.exception('Maintenance tick failed')

    def stop_all_editors(self):
        for eng in (self.unreal, self.unity, self.blender, self.vroid, self.sandbox):
            try:
                eng.stop_all()
            except Exception:
                pass
        return {'stopped': True}

    def shutdown(self):
        self._stop_event.set()
        self.stop_all_editors()
        set_active_device_profile(None)

    def engines_status(self, *, active_modules=None, admin=False):
        allowed = set(active_modules) if active_modules is not None else None
        out = {}
        mapping = (
            ('comfyui', self.comfy.status),
            ('unreal', self.unreal.status),
            ('godot', self.godot.status),
            ('blender', self.blender.status),
            ('unity', self.unity.status),
            ('vroid', self.vroid.status),
            ('sandbox', lambda: self.sandbox.status(include_backend=admin)),
        )
        for mod, fn in mapping:
            if allowed is not None and mod not in allowed:
                continue
            out[mod] = fn()
        return out

    def _prune_ephemeral_dirs(self, max_age_seconds=86400):
        import shutil
        cutoff = time.time() - max_age_seconds
        for sub in ('runs', 'blender-out', 'sandbox-tmp'):
            folder = self.config_store.data_dir / sub
            if not folder.is_dir():
                continue
            for child in folder.iterdir():
                if not child.is_dir():
                    continue
                try:
                    if child.stat().st_mtime < cutoff:
                        shutil.rmtree(child, ignore_errors=True)
                except OSError:
                    pass

    def trigger_privacy_setup(self):
        if os.name != 'nt':
            return {'status': 'unsupported', 'message': 'Windows Firewall setup is only applicable on Windows.'}
        with self._privacy_lock:
            if self.privacy_setup['status'] == 'running':
                return dict(self.privacy_setup)
            self.privacy_setup = {'status': 'running', 'message': 'Waiting for Windows administrator approval...'}

        def _worker():
            try:
                import sys
                repo_root = pathlib.Path(__file__).resolve().parent.parent
                script = str((repo_root / 'scripts' / 'Setup-Privacy.ps1').resolve()).replace("'", "''")
                cfg_file = str(self.config_store.path.resolve()).replace("'", "''")
                py_cur = pathlib.Path(sys.executable).resolve()
                if os.name == 'nt' and py_cur.name.lower() == 'pythonw.exe' and py_cur.with_name('python.exe').is_file():
                    py_cur = py_cur.with_name('python.exe')
                fb_py = str(py_cur).replace("'", "''")
                args_ps = (
                    f"'-NoProfile','-ExecutionPolicy','Bypass','-File','\"{script}\"',"
                    f"'-ConfigPath','\"{cfg_file}\"','-FallbackPython','\"{fb_py}\"'"
                )
                cmd = (
                    "$ErrorActionPreference='Stop'; "
                    f"$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @({args_ps}) -WindowStyle Hidden -Wait -PassThru; "
                    "exit $p.ExitCode"
                )
                res = subprocess.run(
                    ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', cmd],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    creationflags=0x08000000, timeout=300,
                )
                self.guard.invalidate()
                with self._privacy_lock:
                    if res.returncode == 0:
                        self.privacy_setup = {'status': 'ready', 'message': 'Firewall isolation rules updated.'}
                    else:
                        self.privacy_setup = {'status': 'failed', 'message': 'Setup was cancelled or failed; check privacy-setup-error.txt.'}
            except Exception as exc:
                with self._privacy_lock:
                    self.privacy_setup = {'status': 'failed', 'message': str(exc)[:300]}

        threading.Thread(target=_worker, daemon=True).start()
        return dict(self.privacy_setup)
