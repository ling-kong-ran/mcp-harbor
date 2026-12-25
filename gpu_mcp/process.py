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


class EgressGuard:
    """Verifies Windows Firewall outbound isolation rules with a 60s TTL cache.

    Eliminates per-request powershell.exe spawning while keeping fail-closed
    verification when `require_firewall` is enabled.
    """

    def __init__(self, config_store, ttl_seconds=60.0):
        self.config_store = config_store
        self.ttl = float(ttl_seconds)
        self._lock = threading.Lock()
        self._cache = {}  # engine_key -> (bool_ready, expires_at)

    def invalidate(self, engine=None):
        with self._lock:
            if engine is None:
                self._cache.clear()
            else:
                self._cache.pop(engine, None)

    def _resolve_executable(self, engine):
        with self.config_store.lock:
            eng = self.config_store.data.get('engines', {})
        raw = eng.get(engine.replace('-', '_') + '_executable') or ''
        return (pathlib.Path(raw) if raw else None), False

    def _query_firewall_rule(self, engine, exe_path):
        if os.name != 'nt':
            return False
        disp = f'GPU MCP - {engine} - block external network'.replace("'", "''")
        rname = f'GpuMcp-{engine}-BlockExternal'.replace("'", "''")
        script = (
            "$ErrorActionPreference='Stop'; "
            "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
            "$p=New-Object -ComObject HNetCfg.FwPolicy2; "
            "foreach($prof in @(1,2,4)){if(-not $p.FirewallEnabled($prof)){exit 3}}; "
            f"$rules=@($p.Rules | Where-Object {{ $_.Name -eq '{disp}' -or $_.Name -eq '{rname}' }}); "
            "if($rules.Count -eq 0){ exit 2 }; "
            "$out=@(); foreach($r in $rules){ "
            "if(-not $r.Enabled -or $r.Direction -ne 2 -or $r.Action -ne 0 -or "
            "$r.Protocol -ne 256 -or ($r.Profiles -band 7) -ne 7 -or "
            "$r.LocalAddresses -ne '*' -or $r.InterfaceTypes -ne 'All' -or $r.ServiceName){ continue }; "
            "$out += [pscustomobject]@{program=$r.ApplicationName;remote=@($r.RemoteAddresses -split ',')} }; "
            "if($out.Count -eq 0){exit 2}; $out | ConvertTo-Json -Compress"
        )
        try:
            proc = subprocess.run(
                ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
                capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=15, creationflags=0x08000000,
            )
            if proc.returncode != 0:
                return False
            parsed = json.loads(proc.stdout)
            entries = parsed if isinstance(parsed, list) else [parsed]
            expected_prog = os.path.normcase(str(exe_path.resolve()))
            for data in entries:
                prog = os.path.normcase(os.path.normpath(data['program']))
                if prog != expected_prog:
                    continue
                remote = {str(ipaddress.ip_network(s.strip(), strict=False)) for s in data['remote'] if s.strip()}
                # Require strict loopback-only outbound block (blocks ALL external IPv4 including Tailscale & all IPv6).
                if remote == STRICT_BLOCKED_CIDRS:
                    return True
            return False
        except Exception:
            return False

    def ready(self, engine, *, force=False):
        if os.name != 'nt':
            return False
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(engine)
            if not force and cached and now < cached[1]:
                return cached[0]

        exe, _ = self._resolve_executable(engine)
        ok = bool(exe and exe.is_file() and self._query_firewall_rule(engine, exe))

        with self._lock:
            self._cache[engine] = (ok, now + (self.ttl if ok else 10.0))
        return ok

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
