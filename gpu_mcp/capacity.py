"""RAM + GPU VRAM aware admission control and per-project serialization."""
from contextlib import contextmanager
import ctypes
import os
import shutil
import subprocess
import threading
import time

GIB = 1024 ** 3

# Estimated host resource requirements (RAM GiB, VRAM GiB) per engine instance.
ENGINE_BUDGETS = {
    'unreal': (6.0, 5.0),
    'comfyui': (3.0, 6.0),
    'unity': (4.0, 2.5),
    'blender': (2.5, 3.0),
    'vroid': (2.0, 1.5),
    'godot': (1.5, 1.0),
    'sandbox': (1.5, 0.5),
    'archive': (0.5, 0.0),
}


def probe_host_memory():
    """Return (free_ram_bytes, total_ram_bytes, commit_free_bytes) or None."""
    if os.name != 'nt':
        try:
            pages = os.sysconf('SC_AVPHYS_PAGES')
            total_pages = os.sysconf('SC_PHYS_PAGES')
            psize = os.sysconf('SC_PAGE_SIZE')
            free = pages * psize
            total = total_pages * psize
            return free, total, free * 2
        except (AttributeError, OSError, ValueError):
            return None

    class MemoryStatus(ctypes.Structure):
        _fields_ = [
            ('size', ctypes.c_uint32),
            ('load', ctypes.c_uint32),
            ('physical', ctypes.c_uint64),
            ('free', ctypes.c_uint64),
            ('commit', ctypes.c_uint64),
            ('commit_free', ctypes.c_uint64),
            ('virtual', ctypes.c_uint64),
            ('virtual_free', ctypes.c_uint64),
            ('extended', ctypes.c_uint64),
        ]

    status = MemoryStatus()
    status.size = ctypes.sizeof(status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return int(status.free), int(status.physical), int(status.commit_free)


def probe_gpu_vram():
    """Return {'free_mb': int, 'used_mb': int, 'total_mb': int} via nvidia-smi, or None.

    Never returns GPU name or PCI ID; even numeric stats are only shown in the
    local 127.0.0.1 admin UI, never exposed to remote MCP peers.
    """
    exe = shutil.which('nvidia-smi')
    if not exe and os.name == 'nt':
        candidate = r'C:\Windows\System32\nvidia-smi.exe'
        if os.path.isfile(candidate):
            exe = candidate
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, '--query-gpu=memory.total,memory.used,memory.free', '--format=csv,noheader,nounits'],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=3,
            creationflags=0x08000000 if os.name == 'nt' else 0,
        )
        if proc.returncode != 0:
            return None
        line = proc.stdout.strip().splitlines()[0]
        total, used, free = [int(float(part.strip())) for part in line.split(',')[:3]]
        return {'total_mb': total, 'used_mb': used, 'free_mb': free}
    except Exception:
        return None


class ResourceScheduler:
    """Controls engine concurrency with RAM + VRAM admission and per-project locks."""

    def __init__(self, maximum=None, mem_probe=probe_host_memory, vram_probe=probe_gpu_vram):
        self.maximum = self.validate_maximum(maximum)
        self._mem_probe = mem_probe
        self._vram_probe = vram_probe
        self.condition = threading.Condition()
        self.busy_roots = set()
        self.residents = {}        # key -> process-like (.poll())
        self.exclusive_jobs = {}   # key -> lease-like (.poll())
        self.active = set()        # active admission keys
        self.warming = {}          # key -> (monotonic_until, ram_gib, vram_gib)
        self.waiters = {}          # root -> list[{'ticket': obj, 'key': key}]
        self._sample_at = 0.0
        self._mem_sample = None
        self._vram_sample = None

    @staticmethod
    def validate_maximum(value):
        if value is None:
            return None
        if type(value) is not int or not (1 <= value <= 32):
            raise ValueError('render_concurrency must be an integer from 1 to 32 (or null).')
        return value

    def configure(self, maximum):
        with self.condition:
            self.maximum = self.validate_maximum(maximum)
            self.condition.notify_all()

    def _refresh_samples(self, force=False):
        now = time.monotonic()
        if not force and now < self._sample_at:
            return
        self._mem_sample = self._mem_probe()
        self._vram_sample = self._vram_probe()
        self._sample_at = now + 3.0

    def _prune_locked(self):
        self.residents = {k: p for k, p in self.residents.items() if p.poll() is None}
        self.exclusive_jobs = {k: j for k, j in self.exclusive_jobs.items() if j.poll() is None}
        now = time.monotonic()
        used = self.active | set(self.residents.keys())
        self.warming = {k: v for k, v in self.warming.items() if k in used and v[0] > now}
        return used

    def _can_admit(self, key, engine_name, used):
        if key is None or key in used:
            return True, ''
        if self.maximum is not None and len(used) >= self.maximum:
            return False, 'Configured render concurrency limit reached.'
        self._refresh_samples()
        need_ram_gib, need_vram_gib = ENGINE_BUDGETS.get(engine_name, (2.0, 1.0))
        reserved_ram_gib = sum(v[1] for v in self.warming.values())
        reserved_vram_gib = sum(v[2] for v in self.warming.values())

        if self._mem_sample is not None:
            free_ram, _, commit_free = self._mem_sample
            avail_ram_gib = (free_ram / GIB) - reserved_ram_gib
            avail_commit_gib = (commit_free / GIB) - reserved_ram_gib
            # Allow at least one idle instance if host has >= 2 GiB free RAM & 4 GiB commit.
            if len(used) == 0 and (free_ram / GIB) >= 2.0 and (commit_free / GIB) >= 4.0:
                pass
            elif avail_ram_gib < (need_ram_gib + 1.5) or avail_commit_gib < (need_ram_gib + 2.0):
                return False, 'Insufficient host RAM available for another engine instance.'

        if need_vram_gib > 0 and self._vram_sample is not None:
            avail_vram_gib = (self._vram_sample['free_mb'] / 1024.0) - reserved_vram_gib
            if len(used) == 0 and (self._vram_sample['free_mb'] / 1024.0) >= 1.5:
                pass
            elif avail_vram_gib < (need_vram_gib + 0.75):
                return False, 'Insufficient GPU memory available for another engine instance.'

        return True, ''

    def occupied(self, root, *, include_operation=True):
        with self.condition:
            self._prune_locked()
            return (include_operation and root in self.busy_roots) or any(
                k[1] == root for k in self.residents
            )

    def track(self, key, process, *, exclusive=False):
        with self.condition:
            self.residents[key] = process
            if exclusive:
                self.exclusive_jobs[key] = process
            self.condition.notify_all()

    def notify(self):
        with self.condition:
            self.condition.notify_all()

    def queue_limit(self):
        with self.condition:
            base = self.maximum if self.maximum is not None else 4
            return max(8, base * 3)

    def remote_status(self):
        """Privacy-safe abstract capacity summary for remote peers."""
        with self.condition:
            used = self._prune_locked()
            can_more, _ = self._can_admit(('probe', None, None), 'godot', used)
            return {
                'in_use': len(used),
                'maximum': self.maximum,
                'accepting_work': can_more,
            }

    def local_metrics(self):
        """Detailed host metrics strictly for the local 127.0.0.1 Admin UI."""
        with self.condition:
            used = self._prune_locked()
            self._refresh_samples(force=True)
            mem = self._mem_sample
            vram = self._vram_sample
            return {
                'in_use': len(used),
                'maximum': self.maximum,
                'active_engines': [k[0] for k in sorted(used, key=lambda x: str(x))],
                'ram': {
                    'free_gb': round(mem[0] / GIB, 2),
                    'total_gb': round(mem[1] / GIB, 2),
                    'commit_free_gb': round(mem[2] / GIB, 2),
                } if mem else None,
                'vram': dict(vram) if vram else None,
            }

    def _project_available(self, root):
        if root in self.busy_roots:
            return False
        for key, job in tuple(self.exclusive_jobs.items()):
            if key[1] != root:
                continue
            if job.poll() is None:
                return False
            del self.exclusive_jobs[key]
        return True

    def reserve(self, root, key=None):
        ticket = object()
        with self.condition:
            self.waiters.setdefault(root, []).append({'ticket': ticket, 'key': key})
        return ticket

    def release_ticket(self, root, ticket):
        if ticket is None:
            return
        with self.condition:
            entries = self.waiters.get(root)
            if entries:
                entries[:] = [e for e in entries if e['ticket'] is not ticket]
                if not entries:
                    del self.waiters[root]
            self.condition.notify_all()

    @contextmanager
    def operation(self, root, key=None, *, engine=None, queue=False,
                  cancelled=lambda: False, busy_timeout=None, ticket=None, on_wait=None):
        deadline = None if busy_timeout is None else time.monotonic() + busy_timeout
        eng_name = engine or (key[0] if isinstance(key, tuple) and key else 'godot')
        last_reason = None
        with self.condition:
            entries = self.waiters.setdefault(root, [])
            if ticket is None or not any(e['ticket'] is ticket for e in entries):
                ticket = object()
                entries.append({'ticket': ticket, 'key': key})
            try:
                while True:
                    if cancelled():
                        raise ValueError('Operation cancelled.')
                    used = self._prune_locked()
                    admitted, reason = self._can_admit(key, eng_name, used)
                    ahead = False
                    for entry in self.waiters.get(root, ()):
                        if entry['ticket'] is ticket:
                            break
                        ekey = entry['key']
                        if ekey is None:
                            ahead = True
                            break
                        eadm, _ = self._can_admit(ekey, ekey[0] if isinstance(ekey, tuple) else 'godot', used)
                        if eadm:
                            ahead = True
                            break
                    if self._project_available(root) and admitted and not ahead:
                        break
                    if not admitted and not queue:
                        raise ValueError(f'Render capacity is busy: {reason}')
                    if deadline is not None and time.monotonic() >= deadline:
                        raise ValueError('Another operation is active on this workspace. Retry once it finishes.')
                    wait_msg = reason if not admitted else 'Waiting for active operation on this workspace to finish.'
                    if on_wait and wait_msg != last_reason:
                        last_reason = wait_msg
                        try:
                            on_wait(wait_msg)
                        except Exception:
                            pass
                    self.condition.wait(0.5)

                self.busy_roots.add(root)
                if key is not None:
                    if key not in used:
                        ram_g, vram_g = ENGINE_BUDGETS.get(eng_name, (2.0, 1.0))
                        self.warming[key] = (time.monotonic() + 15.0, ram_g, vram_g)
                    self.active.add(key)
            finally:
                cur = self.waiters.get(root)
                if cur:
                    cur[:] = [e for e in cur if e['ticket'] is not ticket]
                    if not cur:
                        del self.waiters[root]
                self.condition.notify_all()
        try:
            yield
        finally:
            with self.condition:
                self.busy_roots.discard(root)
                self.active.discard(key)
                self.condition.notify_all()
