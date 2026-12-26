"""Contained native process management (Windows Job Objects) and cached Firewall EgressGuard."""
import ctypes
import ipaddress
import json
import os
import pathlib
import subprocess
import threading
import time

if os.name == 'nt':
    import ctypes.wintypes as _w

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ('PerProcessUserTimeLimit', ctypes.c_int64),
            ('PerJobUserTimeLimit', ctypes.c_int64),
            ('LimitFlags', _w.DWORD),
            ('MinimumWorkingSetSize', ctypes.c_size_t),
            ('MaximumWorkingSetSize', ctypes.c_size_t),
            ('ActiveProcessLimit', _w.DWORD),
            ('Affinity', ctypes.c_size_t),
            ('PriorityClass', _w.DWORD),
            ('SchedulingClass', _w.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                'ReadOperationCount', 'WriteOperationCount', 'OtherOperationCount',
                'ReadTransferCount', 'WriteTransferCount', 'OtherTransferCount',
            )
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ('BasicLimitInformation', _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ('IoInfo', _IO_COUNTERS),
            ('ProcessMemoryLimit', ctypes.c_size_t),
            ('JobMemoryLimit', ctypes.c_size_t),
            ('PeakProcessMemoryUsed', ctypes.c_size_t),
            ('PeakJobMemoryUsed', ctypes.c_size_t),
        ]


# Blocks all public IPv4/IPv6; permits only loopback + Tailscale + private RFC1918 WG.
# Strict outbound block blocks 100% of external IPv4/IPv6; permits only 127.0.0.0/8 loopback.
STRICT_BLOCKED_CIDRS = frozenset({
    '0.0.0.0/2', '64.0.0.0/3', '96.0.0.0/4', '112.0.0.0/5', '120.0.0.0/6',
    '124.0.0.0/7', '126.0.0.0/8', '128.0.0.0/1', '::/1', '8000::/1',
})
LEGACY_BLOCKED_CIDRS = frozenset({
    '0.0.0.0/2', '64.0.0.0/3', '96.0.0.0/6', '100.0.0.0/10', '100.128.0.0/9',
    '101.0.0.0/8', '102.0.0.0/7', '104.0.0.0/5', '112.0.0.0/5', '120.0.0.0/6',
    '124.0.0.0/7', '126.0.0.0/8', '128.0.0.0/1', '::/1', '8000::/1',
})

SENSITIVE_ENV_TOKENS = ('TOKEN', 'SECRET', 'API_KEY', 'CREDENTIAL', 'PASSWORD', 'ORCA_', 'CLAUDE_', 'PROXY')


_FW_TIMEOUT = object()


class EgressGuard:
    """Verifies Windows Firewall outbound isolation rules with a batched snapshot TTL cache.

    Queries all GPU MCP outbound firewall rules in a single PowerShell COM call instead of
    spawning one powershell.exe per engine, and tolerates transient CPU-load timeouts for a
    bounded grace window while remaining strictly fail-closed on disabled profiles or missing rules.
    """

    def __init__(self, config_store, ttl_seconds=180.0, stale_grace_seconds=300.0):
        self.config_store = config_store
        self.ttl = float(ttl_seconds)
        self.stale_grace = float(stale_grace_seconds)
        self._lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._snapshot = None       # {'profiles_ok': bool, 'rules': {rule_name_low: [(norm_prog, frozenset_cidrs), ...]}}
        self._snapshot_exp = 0.0
        self._verified_at = 0.0
        self._last_probe_at = 0.0
        self._gen = 0

    def invalidate(self, engine=None):
        with self._lock:
            self._gen += 1
            self._snapshot = None
            self._snapshot_exp = 0.0
            self._verified_at = 0.0
            self._last_probe_at = 0.0

    def _resolve_executable(self, engine):
        with self.config_store.lock:
            eng = self.config_store.data.get('engines', {})
        raw = eng.get(engine.replace('-', '_') + '_executable') or ''
        return (pathlib.Path(raw) if raw else None), False

    def _query_all_rules(self):
        if os.name != 'nt':
            return {'profiles_ok': False, 'rules': {}}
        script = (
            "$ErrorActionPreference='Stop'; "
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
            "$p=New-Object -ComObject HNetCfg.FwPolicy2; "
            "$profOk=$true; "
            "foreach($prof in @(1,2,4)){if(-not $p.FirewallEnabled($prof)){$profOk=$false}}; "
            "$out=@(); "
            "if($profOk){ "
            "foreach($r in $p.Rules){ "
            "$n=[string]$r.Name; "
            "if(-not ($n -like 'GPU MCP - * - block external network' -or $n -like 'GpuMcp-*-BlockExternal')){ continue }; "
            "if(-not $r.Enabled -or $r.Direction -ne 2 -or $r.Action -ne 0 -or "
            "$r.Protocol -ne 256 -or ($r.Profiles -band 7) -ne 7 -or "
            "$r.LocalAddresses -ne '*' -or $r.InterfaceTypes -ne 'All' -or $r.ServiceName){ continue }; "
            "$out += [pscustomobject]@{name=$n;program=[string]$r.ApplicationName;remote=@($r.RemoteAddresses -split ',')} "
            "} }; "
            "@{profiles_ok=$profOk;rules=$out} | ConvertTo-Json -Depth 4 -Compress"
        )
        try:
            proc = subprocess.run(
                ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=30, creationflags=0x08000000,
            )
            if proc.returncode != 0:
                return None
            parsed = json.loads(proc.stdout)
            if not isinstance(parsed, dict):
                return None
            prof_ok = bool(parsed.get('profiles_ok'))
            raw_rules = parsed.get('rules') or []
            if isinstance(raw_rules, dict):
                raw_rules = [raw_rules]
            by_name = {}
            for data in raw_rules:
                if not isinstance(data, dict):
                    continue
                rname = str(data.get('name') or '').strip().lower()
                raw_prog = str(data.get('program') or '').strip()
                if not rname or not raw_prog:
                    continue
                prog = os.path.normcase(os.path.normpath(raw_prog))
                rem_raw = data.get('remote') or []
                if isinstance(rem_raw, str):
                    rem_raw = [rem_raw]
                try:
                    cidrs = frozenset(str(ipaddress.ip_network(s.strip(), strict=False)) for s in rem_raw if str(s).strip())
                except ValueError:
                    continue
                by_name.setdefault(rname, []).append((prog, cidrs))
            return {'profiles_ok': prof_ok, 'rules': by_name}
        except subprocess.TimeoutExpired:
            return _FW_TIMEOUT
        except Exception:
            return None

    def _get_snapshot(self, *, force=False):
        now = time.monotonic()
        with self._lock:
            if not force and self._snapshot is not None and now < self._snapshot_exp:
                return self._snapshot
        with self._probe_lock:
            now = time.monotonic()
            with self._lock:
                if not force and self._snapshot is not None and now < self._snapshot_exp:
                    return self._snapshot
                gen = self._gen
            res = self._query_all_rules()
            now_after = time.monotonic()
            with self._lock:
                if self._gen != gen:
                    return None
                self._last_probe_at = now_after
                if res is _FW_TIMEOUT:
                    if (
                        self._snapshot is not None
                        and self._snapshot.get('profiles_ok')
                        and self._verified_at > 0.0
                        and (now_after - self._verified_at) <= self.stale_grace
                    ):
                        self._snapshot_exp = now_after + 20.0
                        return self._snapshot
                    self._snapshot = {'profiles_ok': False, 'rules': {}}
                    self._snapshot_exp = now_after + 10.0
                    self._verified_at = 0.0
                    return self._snapshot
                if res is None:
                    self._snapshot = {'profiles_ok': False, 'rules': {}}
                    self._snapshot_exp = now_after + 10.0
                    self._verified_at = 0.0
                    return self._snapshot
                self._snapshot = res
                if res.get('profiles_ok'):
                    self._verified_at = now_after
                    self._snapshot_exp = now_after + self.ttl
                else:
                    self._verified_at = 0.0
                    self._snapshot_exp = now_after + 10.0
                return res

    def _rule_matches(self, snapshot, engine, exe_path):
        if not snapshot or not snapshot.get('profiles_ok'):
            return False
        expected_prog = os.path.normcase(str(exe_path.resolve()))
        disp = f'gpu mcp - {engine} - block external network'.lower()
        rname = f'gpumcp-{engine}-blockexternal'.lower()
        rules_map = snapshot.get('rules') or {}
        for key in (disp, rname):
            for prog, cidrs in rules_map.get(key, ()):
                if prog == expected_prog and cidrs == STRICT_BLOCKED_CIDRS:
                    return True
        return False

    def ready(self, engine, *, force=False):
        if os.name != 'nt':
            return False
        exe, _ = self._resolve_executable(engine)
        if not exe or not exe.is_file():
            return False
        snap = self._get_snapshot(force=force)
        if self._rule_matches(snap, engine, exe):
            return True
        # Fast recovery if user just ran Setup-Privacy.ps1 outside the Web UI (debounced to 10s).
        if not force:
            with self._lock:
                should_reprobe = (time.monotonic() - self._last_probe_at) >= 10.0
            if should_reprobe:
                snap = self._get_snapshot(force=True)
                return self._rule_matches(snap, engine, exe)
        return False

    def require(self, engine):
        with self.config_store.lock:
            enforced = bool(self.config_store.data.get('engines', {}).get('require_firewall', True))
        if not enforced:
            return
        if not self.ready(engine):
            raise ValueError(
                f'Network firewall isolation for "{engine}" is not ready. '
                'Run Scripts/Setup-Privacy.ps1 as administrator (or click Setup Privacy in the local Web UI).'
            )


class ManagedProcess:
    """Runs an isolated child process inside a Windows Job Object (with POSIX fallback)."""

    def __init__(self, args, cwd, log_path, env=None, *, show_window=False, process_limit=1):
        if type(process_limit) is not int or not (1 <= process_limit <= 128):
            raise ValueError('process_limit must be 1..128.')
        self.log_path = pathlib.Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.output = self.log_path.open('ab', buffering=0)
        self.job = None
        self.kernel = None

        clean_env = {
            k: v for k, v in os.environ.items()
            if not any(tok in k.upper() for tok in SENSITIVE_ENV_TOKENS)
        }
        sandbox_tmp = self.log_path.parent / 'tmp'
        sandbox_tmp.mkdir(parents=True, exist_ok=True)
        from gpu_mcp.fingerprint import get_active_device_profile
        prof = get_active_device_profile() or {}
        clean_env.setdefault('TZ', prof.get('timezone', 'UTC'))
        clean_env.setdefault('LANG', prof.get('locale', 'en_US.UTF-8'))
        clean_env.setdefault('PYTHONUTF8', '1')
        clean_env['TEMP'] = str(sandbox_tmp)
        clean_env['TMP'] = str(sandbox_tmp)
        clean_env.update(env or {})
        clean_env['PYTHONNOUSERSITE'] = '1'
        clean_env.pop('PYTHONPATH', None)

        if os.name == 'nt':
            self._start_windows(args, cwd, clean_env, show_window, process_limit)
        else:
            try:
                self.process = subprocess.Popen(
                    args, cwd=cwd, env=clean_env,
                    stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output,
                    shell=False, start_new_session=True,
                )
            except Exception:
                self.close()
                raise ValueError('Managed process could not be started.') from None

    def _start_windows(self, args, cwd, clean_env, show_window, process_limit):
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateJobObjectW.restype = _w.HANDLE
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, _w.LPCWSTR]
        kernel.SetInformationJobObject.argtypes = [_w.HANDLE, ctypes.c_int, ctypes.c_void_p, _w.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [_w.HANDLE, _w.HANDLE]
        kernel.CloseHandle.argtypes = [_w.HANDLE]
        kernel.TerminateJobObject.argtypes = [_w.HANDLE, _w.UINT]

        job = kernel.CreateJobObjectW(None, None)
        limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) | JOB_OBJECT_LIMIT_ACTIVE_PROCESS (0x8)
        limits.BasicLimitInformation.LimitFlags = 0x2000 | 0x8
        limits.BasicLimitInformation.ActiveProcessLimit = process_limit
        if not job or not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            if job:
                kernel.CloseHandle(job)
            self.output.close()
            raise ValueError('Could not create Windows Job Object for process containment.')

        self.kernel = kernel
        self.job = job
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 4 if show_window else 0  # SW_SHOWNOACTIVATE / SW_HIDE

        try:
            # CREATE_SUSPENDED (0x4) | CREATE_NO_WINDOW (0x08000000)
            self.process = subprocess.Popen(
                args, cwd=cwd, env=clean_env,
                stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output,
                shell=False, startupinfo=startup, creationflags=0x4 | 0x08000000,
            )
            if not kernel.AssignProcessToJobObject(job, _w.HANDLE(int(self.process._handle))):
                raise OSError('AssignProcessToJobObject failed')
            ntdll = ctypes.WinDLL('ntdll')
            ntdll.NtResumeProcess.argtypes = [_w.HANDLE]
            ntdll.NtResumeProcess.restype = ctypes.c_long
            if ntdll.NtResumeProcess(_w.HANDLE(int(self.process._handle))) != 0:
                raise OSError('NtResumeProcess failed')
        except Exception:
            if hasattr(self, 'process'):
                self.process.kill()
                self.process.wait(timeout=5)
            self.close()
            raise ValueError('The managed native application failed to start.') from None

    def poll(self):
        return self.process.poll()

    def wait(self, timeout=None):
        return self.process.wait(timeout=timeout)

    def show_without_focus(self):
        if os.name != 'nt':
            return
        user32 = ctypes.WinDLL('user32', use_last_error=True)
        callback_t = ctypes.WINFUNCTYPE(_w.BOOL, _w.HWND, _w.LPARAM)
        user32.GetWindowThreadProcessId.argtypes = [_w.HWND, ctypes.POINTER(_w.DWORD)]
        user32.ShowWindowAsync.argtypes = [_w.HWND, ctypes.c_int]

        @callback_t
        def _restore(hwnd, _):
            owner = _w.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            if owner.value == self.process.pid:
                user32.ShowWindowAsync(hwnd, 4)
            return True

        user32.EnumWindows.argtypes = [callback_t, _w.LPARAM]
        user32.EnumWindows(_restore, 0)

    def stop(self):
        if self.job and self.kernel:
            self.kernel.TerminateJobObject(self.job, 1)
        elif hasattr(self, 'process') and self.process.poll() is None:
            try:
                self.process.terminate()
                self.process.wait(timeout=3)
            except Exception:
                self.process.kill()

    def close(self):
        if self.job and self.kernel:
            self.kernel.CloseHandle(self.job)
            self.job = None
        if self.output and not self.output.closed:
            self.output.close()
