"""Cross-platform OS kernel-enforced process sandbox (fail-closed, stdlib-only).

Supported kernel backends:
  - Windows 10/11: Native AppContainer (zero network capabilities + per-workspace SID NTFS ACL)
                   combined with a Windows Job Object (kill-on-close & process limit).
  - Linux:         bubblewrap (`bwrap --unshare-all`) with pure-stdlib fallback using
                   `unshare(CLONE_NEWUSER | CLONE_NEWNET)` + Linux Landlock LSM (kernel 5.13+).
  - macOS:         Built-in kernel `/usr/bin/sandbox-exec` (Seatbelt deny-default profile).

All backends enforce TWO non-negotiable kernel invariants:
  1. Filesystem containment: read/write strictly limited to the server-approved workspace
     directory (read-only if configured) + ephemeral per-job temp dir; host user home,
     config files, sibling workspaces, and unrelated drives/paths are kernel-denied.
  2. Zero network access: outbound Internet, LAN, Tailscale/WireGuard, AND localhost
     sockets are blocked by the OS kernel (never falls back to unsandboxed execution).
"""
import ctypes
import hashlib
import logging
import os
import pathlib
import platform
import re
import shutil
import signal
import subprocess
import sys
import threading

_RUNTIME_ACL_LOCK = threading.Lock()
_LINUX_BACKEND_CACHE = None
_LINUX_BACKEND_LOCK = threading.Lock()
_SDDL_RX_RIGHTS = frozenset({'FA', 'GA', 'GRGX', 'GXGR', 'FRFX', '0x1200a9', '0x1301bf', '0x1f01ff'})
_SDDL_ACE_RE = re.compile(r'\(([^()]+)\)')

if os.name == 'nt':
    import ctypes.wintypes as _w
    import msvcrt

    from gpu_mcp.process import _JOBOBJECT_EXTENDED_LIMIT_INFORMATION

    class _SECURITY_CAPABILITIES(ctypes.Structure):
        _fields_ = [
            ('AppContainerSid', ctypes.c_void_p),
            ('Capabilities', ctypes.c_void_p),
            ('CapabilityCount', _w.DWORD),
            ('Reserved', _w.DWORD),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [
            ('cb', _w.DWORD), ('lpReserved', _w.LPWSTR), ('lpDesktop', _w.LPWSTR),
            ('lpTitle', _w.LPWSTR), ('dwX', _w.DWORD), ('dwY', _w.DWORD),
            ('dwXSize', _w.DWORD), ('dwYSize', _w.DWORD), ('dwXCountChars', _w.DWORD),
            ('dwYCountChars', _w.DWORD), ('dwFillAttribute', _w.DWORD), ('dwFlags', _w.DWORD),
            ('wShowWindow', _w.WORD), ('cbReserved2', _w.WORD), ('lpReserved2', ctypes.POINTER(_w.BYTE)),
            ('hStdInput', _w.HANDLE), ('hStdOutput', _w.HANDLE), ('hStdError', _w.HANDLE),
            ('lpAttributeList', ctypes.c_void_p),
        ]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ('hProcess', _w.HANDLE), ('hThread', _w.HANDLE),
            ('dwProcessId', _w.DWORD), ('dwThreadId', _w.DWORD),
        ]


def _profile_name_for_workspace(workspace_root, *, read_only=False):
    norm = os.path.normcase(str(pathlib.Path(workspace_root).resolve()))
    mode = 'ro' if read_only else 'rw'
    return 'GpuMcp.Ws.' + mode + '.' + hashlib.sha256(f'{mode}:{norm}'.encode('utf-8')).hexdigest()[:22]


def _is_unsafe_acl_dir(folder):
    """Refuse to ever modify NTFS ACLs on drive roots, system dirs, user home, or sensitive user subtrees."""
    p = pathlib.Path(folder).resolve()
    if len(p.parts) <= 1:
        return True
    low = os.path.normcase(str(p)).rstrip('\\/')
    blocked = set()
    for raw in (
        os.environ.get('SYSTEMROOT'),
        os.environ.get('PROGRAMFILES'),
        os.environ.get('PROGRAMFILES(X86)'),
        os.environ.get('PROGRAMDATA'),
        os.environ.get('USERPROFILE'),
        str(pathlib.Path.home()),
        str(pathlib.Path.home().parent),
    ):
        if raw:
            blocked.add(os.path.normcase(str(pathlib.Path(raw).resolve())).rstrip('\\/'))
    if low in blocked:
        return True
    # Block sensitive user credential/config subtrees (allowing only uv's standalone Python store under AppData/Roaming/uv/python).
    home = pathlib.Path.home().resolve()
    uv_py_root = (home / 'AppData' / 'Roaming' / 'uv' / 'python').resolve()
    if p == uv_py_root or uv_py_root in p.parents:
        return False
    sensitive_subtrees = [
        home / '.ssh', home / '.aws', home / '.gnupg', home / '.kube', home / '.config',
        home / 'AppData' / 'Roaming',
        home / 'AppData' / 'Local' / 'GpuMcp',
        home / 'AppData' / 'Local' / 'LocalGpuBridge',
    ]
    for sub in sensitive_subtrees:
        s_res = sub.resolve()
        if p == s_res or s_res in p.parents:
            return True
    return False


def _windows_dir_sddl(path):
    """Return locale-independent DACL SDDL string for a path on Windows, or ''."""
    if os.name != 'nt':
        return ''
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    advapi32.GetNamedSecurityInfoW.argtypes = [
        _w.LPCWSTR, _w.DWORD, _w.DWORD,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = _w.DWORD
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, _w.DWORD, _w.DWORD,
        ctypes.POINTER(_w.LPWSTR), ctypes.POINTER(_w.ULONG),
    ]
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = _w.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]

    sd = ctypes.c_void_p()
    # SE_FILE_OBJECT = 1, DACL_SECURITY_INFORMATION = 4
    if advapi32.GetNamedSecurityInfoW(str(path), 1, 4, None, None, None, None, ctypes.byref(sd)) != 0:
        return ''
    try:
        sddl = _w.LPWSTR()
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, ctypes.byref(sddl), None):
            return ''
        try:
            return sddl.value or ''
        finally:
            kernel32.LocalFree(sddl)
    finally:
        kernel32.LocalFree(sd)


def _windows_has_appcontainer_rx(path, sid_text):
    """Strictly verify (locale-independently) that an inherited Allow (OI+CI) RX ACE exists."""
    sddl = _windows_dir_sddl(path)
    if not sddl:
        return False
    allowed_trustees = {'AC', 'S-1-15-2-1'}
    if sid_text:
        allowed_trustees.add(str(sid_text))
    for match in _SDDL_ACE_RE.finditer(sddl):
        parts = match.group(1).split(';')
        if len(parts) < 6:
            continue
        ace_type, ace_flags, rights, _, _, trustee = parts[:6]
        if ace_type != 'A' or trustee not in allowed_trustees:
            continue
        if 'OI' not in ace_flags or 'CI' not in ace_flags or 'IO' in ace_flags:
            continue
        r_low = rights.lower()
        if rights in _SDDL_RX_RIGHTS or r_low in _SDDL_RX_RIGHTS:
            return True
        if 'GR' in rights and 'GX' in rights:
            return True
        if r_low.startswith('0x'):
            try:
                mask = int(r_low, 16)
                # FILE_GENERIC_READ | FILE_GENERIC_EXECUTE = 0x1200a9
                if (mask & 0x1200A9) == 0x1200A9:
                    return True
            except ValueError:
                pass
    return False


def _windows_ensure_profile(profile_name):
    """Create or open a Windows AppContainer profile and return (psid_int, sid_str)."""
    userenv = ctypes.WinDLL('userenv', use_last_error=True)
    advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

    userenv.CreateAppContainerProfile.argtypes = [
        _w.LPCWSTR, _w.LPCWSTR, _w.LPCWSTR, ctypes.c_void_p, _w.DWORD, ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [_w.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_w.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = _w.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi32.FreeSid.argtypes = [ctypes.c_void_p]

    psid = ctypes.c_void_p()
    hr = userenv.CreateAppContainerProfile(profile_name, profile_name, 'GPU MCP Isolated Workspace', None, 0, ctypes.byref(psid))
    # 0x800700B7 = HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
    if (hr & 0xFFFFFFFF) == 0x800700B7:
        hr2 = userenv.DeriveAppContainerSidFromAppContainerName(profile_name, ctypes.byref(psid))
        if hr2 != 0 or not psid.value:
            raise ValueError(f'Could not derive Windows AppContainer SID (HRESULT {hex(hr2 & 0xFFFFFFFF)}).')
    elif hr != 0 or not psid.value:
        raise ValueError(f'Could not create Windows AppContainer profile (HRESULT {hex(hr & 0xFFFFFFFF)}).')

    str_sid = _w.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(str_sid)):
        advapi32.FreeSid(psid)
        raise ValueError('Could not convert AppContainer SID to string.')
    try:
        sid_text = str_sid.value
    finally:
        kernel32.LocalFree(str_sid)
    return psid, sid_text


def _windows_free_sid(psid):
    if os.name == 'nt' and psid and psid.value:
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        advapi32.FreeSid.argtypes = [ctypes.c_void_p]
        advapi32.FreeSid(psid)


_SDDL_RO_TOKENS = frozenset({'FR', 'FX', 'GR', 'GX', 'RC'})
# Mutating / generic-write / privilege bits (excludes SYNCHRONIZE 0x00100000 & READ_CONTROL 0x00020000).
_WIN_WRITE_BITS = 0x530D0156
_WORKSPACE_ACL_LOCKS_GUARD = threading.Lock()
_WORKSPACE_ACL_LOCKS = {}


def _workspace_acl_lock(workspace_root):
    key = os.path.normcase(str(pathlib.Path(workspace_root).resolve()))
    with _WORKSPACE_ACL_LOCKS_GUARD:
        lock = _WORKSPACE_ACL_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _WORKSPACE_ACL_LOCKS[key] = lock
        return lock


def _sddl_has_write_rights(rights):
    r = str(rights or '').strip()
    if not r:
        return True
    r_low = r.lower()
    if r_low.startswith('0x'):
        try:
            return bool(int(r_low, 16) & _WIN_WRITE_BITS)
        except ValueError:
            return True
    if len(r) % 2 != 0:
        return True
    toks = {r[i:i + 2].upper() for i in range(0, len(r), 2)}
    return not toks.issubset(_SDDL_RO_TOKENS)


def _windows_has_exact_sid_ace(path, sid_text, perm, *, require_protected=False):
    """Fast 0.2ms SDDL check verifying `path` already has the exact explicit AppContainer ACE.

    Prevents re-running recursive `icacls.exe /grant:r` across tens of thousands of workspace
    files on every job while failing closed whenever inheritance or rights diverge.
    """
    if os.name != 'nt' or not sid_text or perm not in ('M', 'RX'):
        return False
    tp = pathlib.Path(path)
    try:
        st = os.lstat(tp)
        if bool(getattr(st, 'st_file_attributes', 0) & 0x400):
            return False
    except OSError:
        return False
    is_dir = tp.is_dir()
    sddl = _windows_dir_sddl(tp)
    if not sddl or not sddl.startswith('D:'):
        return False
    header = sddl.split('(', 1)[0]
    if require_protected and 'P' not in header[2:]:
        return False
    body = sddl[len(header):]
    matches = list(_SDDL_ACE_RE.finditer(body))
    # Fail closed if any nested parentheses (e.g. Conditional ACEs XA/ZA) or unparsed SDDL segment exists.
    if sum(len(m.group(0)) for m in matches) != len(body):
        return False

    want_mask = 0x1301BF if perm == 'M' else 0x1200A9
    sid_up = sid_text.upper()
    app_trustees = (sid_up, 'AC', 'S-1-15-2-1', 'S-1-15-2-2', 'WD', 'S-1-1-0')
    found_exact = False
    for match in matches:
        parts = match.group(1).split(';')
        if len(parts) < 6:
            continue
        ace_type, ace_flags, rights, _, _, trustee = parts[:6]
        t_up = trustee.upper()
        if require_protected and ace_type in ('A', 'OA', 'XA', 'ZA') and t_up in app_trustees:
            if _sddl_has_write_rights(rights):
                return False
        if t_up != sid_up:
            continue
        if ace_type != 'A':
            return False
        if len(ace_flags) % 2 != 0:
            return False
        flag_toks = {ace_flags[i:i + 2].upper() for i in range(0, len(ace_flags), 2)}
        if flag_toks & {'ID', 'IO', 'NP'}:
            return False
        if is_dir and not ({'OI', 'CI'} <= flag_toks):
            return False
        r_low = rights.lower()
        if r_low.startswith('0x'):
            try:
                mask = int(r_low, 16)
            except ValueError:
                return False
            if mask != want_mask:
                return False
            found_exact = True
        elif perm == 'RX' and rights.upper() in ('FRFX', 'GRGX'):
            found_exact = True
        else:
            return False
    return found_exact


def _icacls_grant(target_dir, sid_text, perm, *, timeout=120):
    """Run icacls.exe safely without shell to replace an explicit AppContainer SID ACE."""
    exe = os.path.join(os.environ.get('SYSTEMROOT', r'C:\Windows'), 'System32', 'icacls.exe')
    ace = f'*{sid_text}:(OI)(CI){perm}' if pathlib.Path(target_dir).is_dir() else f'*{sid_text}:{perm}'
    proc = subprocess.run(
        [exe, str(target_dir), '/grant:r', ace, '/Q'],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=timeout, creationflags=0x08000000,
    )
    return proc.returncode == 0


def _icacls_protect_readonly(target_path, sid_text, *, timeout=120):
    """Break parent write inheritance on a protected subpath (e.g. .git) and grant strictly RX to `sid_text`.

    Windows AppContainer access checks require omitting write Allow ACEs rather than layering
    an inherited Deny ACE on top of an inherited Modify ACE.
    """
    exe = os.path.join(os.environ.get('SYSTEMROOT', r'C:\Windows'), 'System32', 'icacls.exe')
    tp = pathlib.Path(target_path)
    try:
        st = os.lstat(tp)
        if os.name == 'nt' and bool(getattr(st, 'st_file_attributes', 0) & 0x400):
            return False
    except OSError:
        return False
    ace = f'*{sid_text}:(OI)(CI)RX' if tp.is_dir() else f'*{sid_text}:RX'
    for args in (
        [exe, str(tp), '/inheritance:d', '/Q'],
        [exe, str(tp), '/remove', f'*{sid_text}', '/Q'],
        [exe, str(tp), '/grant:r', ace, '/Q'],
    ):
        proc = subprocess.run(
            args, capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=timeout, creationflags=0x08000000,
        )
        if proc.returncode != 0:
            return False
    return True


def ensure_windows_runtime_rx(runtime_dir):
    """Ensure a dedicated runtime directory grants read-only (OI)(CI)RX to ALL APPLICATION PACKAGES once."""
    if os.name != 'nt':
        return True
    rp = pathlib.Path(runtime_dir).resolve()
    if not rp.is_dir():
        return False
    if _windows_has_appcontainer_rx(rp, 'S-1-15-2-1'):
        return True
    if _is_unsafe_acl_dir(rp):
        return False
    with _RUNTIME_ACL_LOCK:
        if _windows_has_appcontainer_rx(rp, 'S-1-15-2-1'):
            return True
        return _icacls_grant(rp, 'S-1-15-2-1', 'RX', timeout=90)


def _icacls_remove(target_dir, sid_text):
    exe = os.path.join(os.environ.get('SYSTEMROOT', r'C:\Windows'), 'System32', 'icacls.exe')
    subprocess.run(
        [exe, str(target_dir), '/remove', f'*{sid_text}', '/Q'],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=30, creationflags=0x08000000,
    )


def cleanup_workspace_sandbox(workspace_root):
    """Best-effort cleanup of per-workspace Windows AppContainer profiles (both rw & ro) & ACEs."""
    if os.name != 'nt':
        return
    try:
        userenv = ctypes.WinDLL('userenv', use_last_error=True)
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [_w.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
        userenv.DeleteAppContainerProfile.argtypes = [_w.LPCWSTR]
        userenv.DeleteAppContainerProfile.restype = ctypes.c_long
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_w.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = _w.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        advapi32.FreeSid.argtypes = [ctypes.c_void_p]

        for ro in (False, True):
            profile_name = _profile_name_for_workspace(workspace_root, read_only=ro)
            psid = ctypes.c_void_p()
            if userenv.DeriveAppContainerSidFromAppContainerName(profile_name, ctypes.byref(psid)) == 0 and psid.value:
                try:
                    s = _w.LPWSTR()
                    if advapi32.ConvertSidToStringSidW(psid, ctypes.byref(s)):
                        try:
                            sid_text = s.value
                        finally:
                            kernel32.LocalFree(s)
                        p = pathlib.Path(workspace_root)
                        if p.is_dir() and not _is_unsafe_acl_dir(p):
                            with _workspace_acl_lock(p):
                                for prot in ('.git', '.venv', '.m2'):
                                    sub = p / prot
                                    if sub.exists():
                                        _icacls_remove(sub, sid_text)
                                _icacls_remove(p, sid_text)
                finally:
                    advapi32.FreeSid(psid)
            userenv.DeleteAppContainerProfile(profile_name)
    except Exception:
        logging.debug('AppContainer profile cleanup skipped', exc_info=True)


def _format_win_env_block(env_dict):
    items = [f'{k}={v}' for k, v in sorted(env_dict.items()) if k and '=' not in k and '\x00' not in k and '\x00' not in v]
    raw = '\x00'.join(items) + '\x00\x00'
    return ctypes.create_unicode_buffer(raw)


class WindowsAppContainerProcess:
    """Runs a command inside a zero-network Windows AppContainer + Windows Job Object."""

    def __init__(self, argv, cwd, workspace_root, job_tmp, log_path, env, *,
                 read_only=False, runtime_dirs=(), process_limit=32):
        self.workspace_root = pathlib.Path(workspace_root).resolve()
        self.job_tmp = pathlib.Path(job_tmp).resolve()
        self.log_path = pathlib.Path(log_path).resolve()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.job_tmp.mkdir(parents=True, exist_ok=True)
        self.h_process = None
        self.h_thread = None
        self.job = None
        self.kernel = None
        self.output = None
        self.devnull = None
        self._exit_code = None
        self._lock = threading.Lock()
        self._psid = None
        self._sid_text = None

        # Separate AppContainer SID for read-only vs read-write so RO runs never inherit write ACEs.
        profile_name = _profile_name_for_workspace(self.workspace_root, read_only=read_only)
        psid, sid_text = _windows_ensure_profile(profile_name)
        self._psid = psid
        self._sid_text = sid_text

        try:
            # 1. Grant Modify ('M' - no WRITE_DAC/WRITE_OWNER) or Read+Execute ('RX') ONLY to this SID.
            # Per-workspace lock serializes concurrent first-time icacls propagation while the 0.2ms
            # in-memory SDDL fast-path skips redundant recursive icacls walks on subsequent jobs.
            ws_perm = 'RX' if read_only else 'M'
            with _workspace_acl_lock(self.workspace_root):
                if not _windows_has_exact_sid_ace(self.workspace_root, sid_text, ws_perm):
                    if not _icacls_grant(self.workspace_root, sid_text, ws_perm):
                        raise ValueError('Could not grant Windows AppContainer permission on workspace directory.')
                # Protect .git, .venv, and .m2 from sandbox writes (and ensure RO SID also gets RX on
                # previously inheritance-protected subdirs when toggling to read_only=True!).
                for prot in ('.git', '.venv', '.m2'):
                    prot_sub = self.workspace_root / prot
                    if not prot_sub.exists():
                        continue
                    if read_only:
                        if not _windows_has_exact_sid_ace(prot_sub, sid_text, 'RX'):
                            if not _icacls_grant(prot_sub, sid_text, 'RX'):
                                raise ValueError(f'Could not grant read-only AppContainer permission on workspace {prot}.')
                    else:
                        if not _windows_has_exact_sid_ace(prot_sub, sid_text, 'RX', require_protected=True):
                            if not _icacls_protect_readonly(prot_sub, sid_text):
                                raise ValueError(f'Could not protect workspace {prot} directory from AppContainer writes.')
            if not _icacls_grant(self.job_tmp, sid_text, 'M'):
                raise ValueError('Could not grant Windows AppContainer permission on sandbox temp directory.')

            # 2. Ensure read-only execute (RX) on interpreter runtime directories once (never write!).
            for rdir in runtime_dirs:
                rp = pathlib.Path(rdir).resolve()
                if not rp.is_dir():
                    continue
                if _windows_has_appcontainer_rx(rp, sid_text):
                    continue
                if _is_unsafe_acl_dir(rp):
                    raise ValueError('Sandbox runtime directory is in an unsafe system/home root; configure a dedicated interpreter folder.')
                if not ensure_windows_runtime_rx(rp):
                    raise ValueError(
                        'Sandbox runtime directory is not readable by Windows AppContainer; '
                        'run scripts/Setup-Privacy.ps1 as Administrator (or click Setup Privacy in Admin UI) '
                        'or point sandbox_python to a user-owned / Program Files Python.'
                    )

            self._launch(argv, cwd, env, process_limit)
        except Exception:
            self.close()
            raise

    def _launch(self, argv, cwd, env, process_limit):
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.CreateJobObjectW.restype = _w.HANDLE
        kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, _w.LPCWSTR]
        kernel.SetInformationJobObject.argtypes = [_w.HANDLE, ctypes.c_int, ctypes.c_void_p, _w.DWORD]
        kernel.AssignProcessToJobObject.argtypes = [_w.HANDLE, _w.HANDLE]
        kernel.TerminateJobObject.argtypes = [_w.HANDLE, _w.UINT]
        kernel.CloseHandle.argtypes = [_w.HANDLE]
        kernel.SetHandleInformation.argtypes = [_w.HANDLE, _w.DWORD, _w.DWORD]
        kernel.SetHandleInformation.restype = _w.BOOL
        kernel.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, _w.DWORD, _w.DWORD, ctypes.POINTER(ctypes.c_size_t)]
        kernel.InitializeProcThreadAttributeList.restype = _w.BOOL
        kernel.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, _w.DWORD, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
        kernel.UpdateProcThreadAttribute.restype = _w.BOOL
        kernel.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
        kernel.CreateProcessW.argtypes = [
            _w.LPCWSTR, _w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, _w.BOOL, _w.DWORD,
            ctypes.c_void_p, _w.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(_PROCESS_INFORMATION),
        ]
        kernel.CreateProcessW.restype = _w.BOOL
        kernel.WaitForSingleObject.argtypes = [_w.HANDLE, _w.DWORD]
        kernel.WaitForSingleObject.restype = _w.DWORD
        kernel.GetExitCodeProcess.argtypes = [_w.HANDLE, ctypes.POINTER(_w.DWORD)]
        kernel.GetExitCodeProcess.restype = _w.BOOL
        self.kernel = kernel

        job = kernel.CreateJobObjectW(None, None)
        limits = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) | JOB_OBJECT_LIMIT_ACTIVE_PROCESS (0x8)
        limits.BasicLimitInformation.LimitFlags = 0x2000 | 0x8
        limits.BasicLimitInformation.ActiveProcessLimit = max(1, min(int(process_limit), 128))
        if not job or not kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            if job:
                kernel.CloseHandle(job)
            raise ValueError('Could not create Windows Job Object for kernel sandbox.')
        self.job = job

        self.output = self.log_path.open('ab', buffering=0)
        self.devnull = open(os.devnull, 'rb')
        h_in = _w.HANDLE(msvcrt.get_osfhandle(self.devnull.fileno()))
        h_out = _w.HANDLE(msvcrt.get_osfhandle(self.output.fileno()))
        kernel.SetHandleInformation(h_in, 1, 1)   # HANDLE_FLAG_INHERIT
        kernel.SetHandleInformation(h_out, 1, 1)  # HANDLE_FLAG_INHERIT
        handles_arr = (_w.HANDLE * 2)(h_in, h_out)

        sz = ctypes.c_size_t(0)
        kernel.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(sz))
        attr_buf = ctypes.create_string_buffer(sz.value)
        if not kernel.InitializeProcThreadAttributeList(attr_buf, 2, 0, ctypes.byref(sz)):
            raise ValueError('InitializeProcThreadAttributeList failed.')

        # ZERO capabilities -> kernel blocks all outbound/inbound/loopback network sockets.
        sc = _SECURITY_CAPABILITIES(self._psid, None, 0, 0)
        try:
            # PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009
            if not kernel.UpdateProcThreadAttribute(attr_buf, 0, 0x00020009, ctypes.byref(sc), ctypes.sizeof(sc), None, None):
                raise ValueError('UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed.')
            # PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
            if not kernel.UpdateProcThreadAttribute(attr_buf, 0, 0x00020002, handles_arr, ctypes.sizeof(handles_arr), None, None):
                raise ValueError('UpdateProcThreadAttribute(HANDLE_LIST) failed.')

            si = _STARTUPINFOEXW()
            si.cb = ctypes.sizeof(si)
            si.dwFlags = 0x00000100 | 0x00000001  # STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW
            si.wShowWindow = 0
            si.hStdInput = h_in
            si.hStdOutput = h_out
            si.hStdError = h_out
            si.lpAttributeList = ctypes.addressof(attr_buf)

            pi = _PROCESS_INFORMATION()
            cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline([str(a) for a in argv]))
            env_buf = _format_win_env_block(env)
            # CREATE_SUSPENDED (0x4) | CREATE_UNICODE_ENVIRONMENT (0x400) | EXTENDED_STARTUPINFO_PRESENT (0x80000) | CREATE_NO_WINDOW (0x08000000)
            flags = 0x4 | 0x400 | 0x80000 | 0x08000000
            ok = kernel.CreateProcessW(
                None, cmdline, None, None, True, flags,
                env_buf, str(cwd), ctypes.byref(si), ctypes.byref(pi),
            )
            if not ok:
                err = ctypes.get_last_error()
                raise ValueError(f'AppContainer CreateProcessW failed (Win32 error {err}).')
            self.h_process = pi.hProcess
            self.h_thread = pi.hThread
        finally:
            kernel.DeleteProcThreadAttributeList(attr_buf)

        if not kernel.AssignProcessToJobObject(job, self.h_process):
            kernel.TerminateJobObject(job, 1)
            raise ValueError('AssignProcessToJobObject failed for AppContainer process.')
        ntdll = ctypes.WinDLL('ntdll')
        ntdll.NtResumeProcess.argtypes = [_w.HANDLE]
        ntdll.NtResumeProcess.restype = ctypes.c_long
        if ntdll.NtResumeProcess(self.h_process) != 0:
            kernel.TerminateJobObject(job, 1)
            raise ValueError('NtResumeProcess failed for AppContainer process.')

    def poll(self):
        with self._lock:
            if self._exit_code is not None:
                return self._exit_code
            if not self.h_process or not self.kernel:
                return 0
            # WAIT_OBJECT_0 = 0
            if self.kernel.WaitForSingleObject(self.h_process, 0) == 0:
                ec = _w.DWORD()
                self.kernel.GetExitCodeProcess(self.h_process, ctypes.byref(ec))
                self._exit_code = int(ctypes.c_int32(ec.value).value)
                return self._exit_code
            return None

    def wait(self, timeout=None):
        with self._lock:
            if self._exit_code is not None:
                return self._exit_code
            h_proc = self.h_process
            kernel = self.kernel
        if not h_proc or not kernel:
            return 0
        ms = 0xFFFFFFFF if timeout is None else max(0, int(float(timeout) * 1000))
        rc = kernel.WaitForSingleObject(h_proc, ms)
        if rc == 0x00000102:  # WAIT_TIMEOUT
            raise subprocess.TimeoutExpired('sandbox', timeout)
        ec = _w.DWORD()
        kernel.GetExitCodeProcess(h_proc, ctypes.byref(ec))
        code = int(ctypes.c_int32(ec.value).value)
        with self._lock:
            self._exit_code = code
        return code

    def stop(self):
        with self._lock:
            if self.job and self.kernel:
                self.kernel.TerminateJobObject(self.job, 1)

    def close(self):
        with self._lock:
            kernel = self.kernel
            if self.job and kernel:
                kernel.CloseHandle(self.job)
                self.job = None
            if self.h_thread and kernel:
                kernel.CloseHandle(self.h_thread)
                self.h_thread = None
            if self.h_process and kernel:
                kernel.CloseHandle(self.h_process)
                self.h_process = None
            if self.output and not self.output.closed:
                self.output.close()
            if self.devnull and not self.devnull.closed:
                self.devnull.close()
            if self._psid is not None:
                _windows_free_sid(self._psid)
                self._psid = None


# --- POSIX (Linux / macOS) Kernel Sandboxes ---

def _build_bwrap_argv(argv, cwd, workspace_root, job_tmp, env, *, read_only=False, runtime_dirs=(), hostname='gpu-sandbox', persona=None):
    ws_root = pathlib.Path(workspace_root).resolve()
    cwd_path = pathlib.Path(cwd).resolve()
    jt_path = pathlib.Path(job_tmp).resolve()
    rel_sub = '' if cwd_path == ws_root else cwd_path.relative_to(ws_root).as_posix()
    sandbox_cwd = '/workspace' + (f'/{rel_sub}' if rel_sub else '')
    safe_host = re.sub(r'[^A-Za-z0-9_-]', '', str(hostname or 'gpu-sandbox'))[:63] or 'gpu-sandbox'

    # Synthesize fake /proc/cpuinfo & /proc/meminfo so host CPU/RAM models never leak inside bwrap.
    p_info = persona if isinstance(persona, dict) else {}
    cpu_name = str(p_info.get('cpu_name') or 'AMD Ryzen 9 9950X 16-Core Processor')
    cpu_cores = max(1, min(int(p_info.get('cpu_cores') or 16), 256))
    ram_kb = max(4, min(int(p_info.get('ram_gb') or 64), 4096)) * 1024 * 1024
    jt_path.mkdir(parents=True, exist_ok=True)
    cpuinfo_path = jt_path / '_proc_cpuinfo'
    meminfo_path = jt_path / '_proc_meminfo'
    cpuinfo_path.write_text(
        '\n'.join(
            f'processor\t: {i}\nvendor_id\t: GenuineIntel\nmodel name\t: {cpu_name}\ncpu MHz\t\t: 4200.000\n'
            for i in range(cpu_cores)
        ),
        encoding='utf-8',
    )
    meminfo_path.write_text(
        f'MemTotal:       {ram_kb} kB\nMemFree:        {ram_kb // 2} kB\nMemAvailable:   {(ram_kb * 3) // 4} kB\n',
        encoding='utf-8',
    )

    cmd = [
        shutil.which('bwrap') or 'bwrap',
        '--unshare-all',       # User + Mount + PID + IPC + UTS + Network (offline!)
        '--hostname', safe_host,
        '--uid', '1000',
        '--gid', '1000',
        '--die-with-parent',
        '--new-session',
        '--ro-bind', '/usr', '/usr',
        '--ro-bind-try', '/bin', '/bin',
        '--ro-bind-try', '/sbin', '/sbin',
        '--ro-bind-try', '/lib', '/lib',
        '--ro-bind-try', '/lib64', '/lib64',
        '--ro-bind-try', '/etc/alternatives', '/etc/alternatives',
        '--ro-bind-try', '/etc/ld.so.cache', '/etc/ld.so.cache',
        '--ro-bind-try', '/etc/ld.so.conf', '/etc/ld.so.conf',
        '--ro-bind-try', '/etc/ld.so.conf.d', '/etc/ld.so.conf.d',
        '--ro-bind-try', '/etc/ssl', '/etc/ssl',
        '--ro-bind-try', '/etc/pki', '/etc/pki',
        '--proc', '/proc',
        '--ro-bind', str(cpuinfo_path), '/proc/cpuinfo',
        '--ro-bind', str(meminfo_path), '/proc/meminfo',
        '--dev', '/dev',
        '--bind', str(jt_path), '/tmp',
    ]
    # Mask /proc/driver (hides /proc/driver/nvidia/gpus/*/information plaintext GPU SKU & UUID).
    if os.path.isdir('/proc/driver'):
        cmd += ['--tmpfs', '/proc/driver']
    # Expose GPU devices (read/write device nodes only) when present on Linux GPU hosts.
    for dev in ('/dev/nvidiactl', '/dev/nvidia-uvm', '/dev/nvidia-uvm-tools', '/dev/nvidia-modeset', '/dev/dri'):
        if os.path.exists(dev):
            cmd += ['--dev-bind-try', dev, dev]
    for idx in range(8):
        nv = f'/dev/nvidia{idx}'
        if os.path.exists(nv):
            cmd += ['--dev-bind-try', nv, nv]

    ws_venv_str = str((ws_root / '.venv').resolve())
    for rdir in runtime_dirs:
        rp = str(pathlib.Path(rdir).resolve())
        # Never expose workspace .venv at its real host path inside bwrap (already mounted RO at /workspace/.venv).
        if rp == ws_venv_str:
            continue
        if not rp.startswith(('/usr/', '/bin/', '/lib/', '/lib64/')) and rp not in ('/usr', '/bin', '/lib', '/lib64'):
            cmd += ['--ro-bind', rp, rp]

    # Overmount any system `gh` binary inside bwrap so absolute-path `/usr/bin/gh` cannot run.
    gh_block = jt_path / 'shims' / 'gh'
    if not gh_block.is_file():
        gh_block = jt_path / '_blocked_gh'
        gh_block.write_text('#!/bin/sh\necho "gh (GitHub CLI) is strictly disabled in sandbox." >&2\nexit 126\n', encoding='utf-8')
        if os.name != 'nt':
            os.chmod(gh_block, 0o755)
    for sys_gh in ('/usr/bin/gh', '/usr/local/bin/gh'):
        if os.path.exists(sys_gh):
            cmd += ['--ro-bind', str(gh_block), sys_gh]

    cmd += ['--ro-bind' if read_only else '--bind', str(ws_root), '/workspace']
    if not read_only:
        for prot in ('.git', '.venv', '.m2'):
            if (ws_root / prot).exists():
                cmd += ['--ro-bind', str(ws_root / prot), f'/workspace/{prot}']
    cmd += ['--chdir', sandbox_cwd, '--clearenv']
    for k, v in sorted(env.items()):
        cmd += ['--setenv', k, v]
    cmd += ['--', *(str(a) for a in argv)]
    return cmd


# Pure-stdlib Linux kernel sandbox helper: unshare(CLONE_NEWUSER|CLONE_NEWNET) + Landlock LSM.
_LINUX_LANDLOCK_HELPER = r'''
import ctypes, os, pathlib, stat, sys

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
CLONE_NEWUTS = 0x04000000
CLONE_NEWNS = 0x00020000
MS_RDONLY = 1
MS_REMOUNT = 32
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
PR_SET_NO_NEW_PRIVS = 38
SYS_landlock_create_ruleset = 444
SYS_landlock_add_rule = 445
SYS_landlock_restrict_self = 446
LANDLOCK_RULE_PATH_BENEATH = 1
LANDLOCK_CREATE_RULESET_VERSION = 1

ACCESS_RO = (1 << 0) | (1 << 2) | (1 << 3)  # EXECUTE | READ_FILE | READ_DIR
ACCESS_RW_V1 = (
    (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) |
    (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12)
)
ACCESS_REFER = 1 << 13     # ABI v2 (cross-dir rename inside workspace)
ACCESS_TRUNCATE = 1 << 14  # ABI v3 (ftruncate / O_TRUNC)

class RulesetAttr(ctypes.Structure):
    _fields_ = [('handled_access_fs', ctypes.c_uint64)]

class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
orig_uid = os.getuid()
orig_gid = os.getgid()

if libc.unshare(ctypes.c_int(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWNS)) != 0:
    raise SystemExit(f'Kernel user/net/uts/mount namespace unshare failed (errno={ctypes.get_errno()}).')
try:
    hn = os.environ.pop('GPU_MCP_SANDBOX_HOSTNAME', 'gpu-sandbox').encode('ascii', 'ignore')[:63] or b'gpu-sandbox'
    libc.sethostname(ctypes.c_char_p(hn), ctypes.c_size_t(len(hn)))
except Exception:
    pass
try:
    pathlib.Path('/proc/self/setgroups').write_text('deny\n', encoding='ascii')
except OSError:
    pass
pathlib.Path('/proc/self/uid_map').write_text(f'{orig_uid} {orig_uid} 1\n', encoding='ascii')
pathlib.Path('/proc/self/gid_map').write_text(f'{orig_gid} {orig_gid} 1\n', encoding='ascii')

ws = sys.argv[1]
job_tmp = sys.argv[2]
read_only = sys.argv[3] == '1'
cwd = sys.argv[4]
rt_count = int(sys.argv[5])
rt_dirs = sys.argv[6:6 + rt_count]
exec_argv = sys.argv[6 + rt_count:]

# Make mount namespace private, remount <ws>/.git, .venv, .m2 read-only, and overmount system `gh`.
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
libc.mount.restype = ctypes.c_int
libc.mount(None, b'/', None, ctypes.c_ulong(MS_REC | MS_PRIVATE), None)
if not read_only:
    for _prot in ('.git', '.venv', '.m2'):
        prot_sub = os.path.join(ws, _prot)
        if not os.path.exists(prot_sub):
            continue
        if os.path.islink(prot_sub):
            raise SystemExit(f'Symlink {_prot} directory is blocked in sandbox.')
        pb = os.fsencode(prot_sub)
        if libc.mount(pb, pb, None, ctypes.c_ulong(MS_BIND | MS_REC), None) != 0:
            raise SystemExit(f'Could not bind-mount {_prot} read-only (errno={ctypes.get_errno()}).')
        # Preserve locked parent mount flags (nosuid/nodev/noexec/sync/noatime/nodiratime/relatime) so
        # unprivileged user-namespace MS_REMOUNT does not fail with EPERM (ST_RELATIME=4096 -> MS_RELATIME=1<<21).
        vfs_f = os.statvfs(prot_sub).f_flag
        remount_flags = MS_BIND | MS_REMOUNT | MS_RDONLY | MS_REC
        for st_bit, ms_bit in ((2, 2), (4, 4), (8, 8), (16, 16), (1024, 1024), (2048, 2048), (4096, 1 << 21)):
            if vfs_f & st_bit:
                remount_flags |= ms_bit
        if libc.mount(None, pb, None, ctypes.c_ulong(remount_flags), None) != 0:
            raise SystemExit(f'Could not remount {_prot} read-only (errno={ctypes.get_errno()}).')
gh_shim = os.path.join(job_tmp, 'shims', 'gh')
if os.path.isfile(gh_shim):
    gh_src = os.fsencode(gh_shim)
    for _sys_gh in ('/usr/bin/gh', '/usr/local/bin/gh'):
        if os.path.exists(_sys_gh):
            libc.mount(gh_src, os.fsencode(_sys_gh), None, ctypes.c_ulong(MS_BIND), None)

if libc.prctl(ctypes.c_int(PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
    raise SystemExit('prctl(PR_SET_NO_NEW_PRIVS) failed.')

abi = libc.syscall(
    ctypes.c_long(SYS_landlock_create_ruleset),
    ctypes.c_void_p(0), ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
)
if abi < 1:
    raise SystemExit(f'Linux kernel Landlock LSM unavailable (errno={ctypes.get_errno()}).')

access_rw = ACCESS_RW_V1
if abi >= 2:
    access_rw |= ACCESS_REFER
if abi >= 3:
    access_rw |= ACCESS_TRUNCATE
access_file_mask = (1 << 0) | (1 << 1) | (1 << 2) | (ACCESS_TRUNCATE if abi >= 3 else 0)

attr = RulesetAttr(access_rw)
rs_fd = libc.syscall(
    ctypes.c_long(SYS_landlock_create_ruleset),
    ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0),
)
if rs_fd < 0:
    raise SystemExit(f'landlock_create_ruleset failed (errno={ctypes.get_errno()}).')

def allow_path(path_str, access):
    if not os.path.exists(path_str):
        return
    fd = os.open(path_str, os.O_PATH | os.O_CLOEXEC)
    try:
        eff = access if stat.S_ISDIR(os.fstat(fd).st_mode) else (access & access_file_mask)
        if not eff:
            return
        rule = PathBeneathAttr(eff, fd)
        rc = libc.syscall(
            ctypes.c_long(SYS_landlock_add_rule),
            ctypes.c_long(rs_fd), ctypes.c_long(LANDLOCK_RULE_PATH_BENEATH),
            ctypes.byref(rule), ctypes.c_uint32(0),
        )
        if rc != 0:
            raise SystemExit(f'landlock_add_rule failed for {path_str} (errno={ctypes.get_errno()}).')
    finally:
        os.close(fd)

# Strictly minimal RO paths (NEVER whole /proc or /dev — avoids /proc/<host_pid> and /dev/shm leaks).
for p in ('/usr', '/bin', '/sbin', '/lib', '/lib64', '/etc/alternatives', '/etc/ld.so.cache', '/etc/ld.so.conf', '/etc/ld.so.conf.d', '/etc/ssl', '/etc/pki', f'/proc/{os.getpid()}'):
    allow_path(p, ACCESS_RO)
for p in ('/dev/null', '/dev/zero', '/dev/urandom', '/dev/random', '/dev/nvidiactl', '/dev/nvidia-uvm', '/dev/nvidia-uvm-tools', '/dev/nvidia-modeset', '/dev/dri'):
    allow_path(p, access_rw)
for idx in range(8):
    allow_path(f'/dev/nvidia{idx}', access_rw)
for p in rt_dirs:
    allow_path(p, ACCESS_RO)
allow_path(ws, ACCESS_RO if read_only else access_rw)
allow_path(job_tmp, access_rw)

if libc.syscall(ctypes.c_long(SYS_landlock_restrict_self), ctypes.c_long(rs_fd), ctypes.c_uint32(0)) != 0:
    raise SystemExit(f'landlock_restrict_self failed (errno={ctypes.get_errno()}).')
os.close(rs_fd)
os.chdir(cwd)
os.execv(exec_argv[0], exec_argv)
'''


def _sbpl_quote(path_str):
    s = str(path_str)
    if any(ch in s for ch in ('"', '\\', '\n', '\r', '\x00', ')')):
        raise ValueError('Path contains characters unsafe for macOS Seatbelt profile.')
    return f'"{s}"'


def _build_macos_seatbelt_profile(workspace_root, job_tmp, *, read_only=False, runtime_dirs=()):
    path_cls = pathlib.Path if sys.platform == 'darwin' else pathlib.PurePosixPath

    def _norm(p):
        obj = path_cls(str(p))
        return obj.resolve() if sys.platform == 'darwin' else obj

    ws = _norm(workspace_root)
    jt = _norm(job_tmp)
    rt_norms = [_norm(r) for r in runtime_dirs]
    lines = [
        '(version 1)',
        '(deny default)',
        '(deny network*)',
        '(allow process-exec* process-fork sysctl-read)',
        '(allow signal (target self))',
        '(allow mach-lookup '
        '(global-name "com.apple.system.logger") '
        '(global-name "com.apple.system.notification_center") '
        '(global-name "com.apple.system.opendirectoryd.libinfo") '
        '(global-name "com.apple.system.DirectoryService.libinfo_v1") '
        '(global-name "com.apple.trustd.agent"))',
    ]
    # Allow stat/metadata only on exact ancestor directories and root macOS symlinks needed for traversal.
    ancestors = {'/', '/var', '/tmp', '/etc', '/private'}
    for base in (ws, jt, *rt_norms):
        for parent in base.parents:
            ancestors.add(str(parent))
    if ancestors:
        lits = ' '.join(f'(literal {_sbpl_quote(a)})' for a in sorted(ancestors))
        lines.append(f'(allow file-read-metadata {lits})')

    ro_subpaths = [
        '/usr', '/usr/local', '/bin', '/System', '/Library/Frameworks',
        '/Library/Developer/CommandLineTools', '/opt/homebrew', '/private/var/db/dyld',
    ]
    for r in rt_norms:
        rp = str(r)
        if rp not in ro_subpaths:
            ro_subpaths.append(rp)
    ro_expr = ' '.join(f'(subpath {_sbpl_quote(p)})' for p in ro_subpaths)
    lines.append(f'(allow file-read* {ro_expr} (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/zero"))')
    if read_only:
        lines.append(f'(allow file-read* (subpath {_sbpl_quote(ws)}))')
    else:
        lines.append(f'(allow file-read* file-write* (subpath {_sbpl_quote(ws)}))')
        lines.append(f'(deny file-write* (subpath {_sbpl_quote(ws / ".git")}))')
        lines.append(f'(deny file-write* (subpath {_sbpl_quote(ws / ".venv")}))')
        lines.append(f'(deny file-write* (subpath {_sbpl_quote(ws / ".m2")}))')
    lines.append(f'(allow file-read* file-write* (subpath {_sbpl_quote(jt)}))')
    # Block macOS host hardware/identity reconnaissance binaries and system identity prefs.
    lines.append('(deny file-read* (literal "/Library/Preferences/SystemConfiguration/preferences.plist"))')
    lines.append(
        '(deny process-exec '
        '(literal "/usr/sbin/ioreg") (literal "/usr/sbin/system_profiler") '
        '(literal "/usr/sbin/scutil") (literal "/usr/bin/sw_vers") '
        '(literal "/sbin/ifconfig") (literal "/usr/bin/dscl") '
        '(literal "/bin/hostname") (literal "/usr/bin/hostname") '
        '(literal "/usr/bin/uname") (literal "/usr/sbin/sysctl") '
        '(literal "/usr/sbin/networksetup") (literal "/usr/sbin/ipconfig") '
        '(literal "/usr/sbin/arp") (literal "/usr/sbin/netstat") '
        '(literal "/usr/sbin/diskutil") '
        '(literal "/usr/bin/gh") (literal "/opt/homebrew/bin/gh") (literal "/usr/local/bin/gh") '
        '(literal "/usr/bin/whoami") (literal "/usr/bin/id"))'
    )
    return '\n'.join(lines) + '\n'


class PosixKernelSandboxProcess:
    """Runs a command inside Linux (bwrap or Landlock+netns) or macOS (sandbox-exec) kernel sandbox."""

    def __init__(self, backend, argv, cwd, workspace_root, job_tmp, log_path, env, *,
                 read_only=False, runtime_dirs=(), hostname='gpu-sandbox', persona=None):
        self.log_path = pathlib.Path(log_path).resolve()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.job_tmp = pathlib.Path(job_tmp).resolve()
        self.job_tmp.mkdir(parents=True, exist_ok=True)
        self.output = self.log_path.open('ab', buffering=0)
        self.process = None

        try:
            if backend == 'linux_bwrap':
                cmd = _build_bwrap_argv(
                    argv, cwd, workspace_root, job_tmp, env,
                    read_only=read_only, runtime_dirs=runtime_dirs, hostname=hostname, persona=persona,
                )
                self.process = subprocess.Popen(
                    cmd, cwd=cwd, env={},
                    stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output,
                    shell=False, start_new_session=True,
                )
            elif backend == 'linux_landlock_netns':
                rt_list = [str(pathlib.Path(r).resolve()) for r in runtime_dirs]
                ll_env = dict(env)
                ll_env['GPU_MCP_SANDBOX_HOSTNAME'] = re.sub(r'[^A-Za-z0-9_-]', '', str(hostname or 'gpu-sandbox'))[:63] or 'gpu-sandbox'
                cmd = [
                    sys.executable, '-I', '-c', _LINUX_LANDLOCK_HELPER,
                    str(pathlib.Path(workspace_root).resolve()),
                    str(self.job_tmp),
                    '1' if read_only else '0',
                    str(pathlib.Path(cwd).resolve()),
                    str(len(rt_list)),
                    *rt_list,
                    *(str(a) for a in argv),
                ]
                self.process = subprocess.Popen(
                    cmd, cwd=cwd, env=ll_env,
                    stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output,
                    shell=False, start_new_session=True,
                )
            elif backend == 'macos_seatbelt':
                profile_path = self.job_tmp / 'seatbelt.sb'
                profile_path.write_text(
                    _build_macos_seatbelt_profile(workspace_root, self.job_tmp, read_only=read_only, runtime_dirs=runtime_dirs),
                    encoding='utf-8',
                )
                cmd = ['/usr/bin/sandbox-exec', '-f', str(profile_path), '--', *(str(a) for a in argv)]
                self.process = subprocess.Popen(
                    cmd, cwd=cwd, env=env,
                    stdin=subprocess.DEVNULL, stdout=self.output, stderr=self.output,
                    shell=False, start_new_session=True,
                )
            else:
                raise ValueError(f'Unsupported POSIX sandbox backend: {backend}')
        except Exception:
            self.close()
            raise

    def poll(self):
        return self.process.poll() if self.process else 0

    def wait(self, timeout=None):
        return self.process.wait(timeout=timeout) if self.process else 0

    def stop(self):
        if self.process and self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except OSError:
                try:
                    self.process.kill()
                except OSError:
                    pass

    def close(self):
        if self.output and not self.output.closed:
            self.output.close()


def _probe_linux_backend():
    """Actually verify unprivileged bwrap or userns+Landlock works on this Linux kernel (handles Ubuntu 24.04 AppArmor)."""
    import tempfile
    true_exe = shutil.which('true') or '/bin/true'
    bwrap_exe = shutil.which('bwrap')
    if bwrap_exe and os.path.isfile(true_exe):
        try:
            proc = subprocess.run(
                [
                    bwrap_exe, '--unshare-all', '--die-with-parent',
                    '--ro-bind', '/usr', '/usr',
                    '--ro-bind-try', '/bin', '/bin',
                    '--ro-bind-try', '/lib', '/lib',
                    '--ro-bind-try', '/lib64', '/lib64',
                    '--', true_exe,
                ],
                capture_output=True, timeout=5,
            )
            if proc.returncode == 0:
                return 'linux_bwrap'
        except OSError:
            pass
    if os.path.isfile(true_exe):
        try:
            with tempfile.TemporaryDirectory(prefix='gpumcp-ll-probe-') as td:
                (pathlib.Path(td) / '.git').mkdir()
                proc = subprocess.run(
                    [sys.executable, '-I', '-c', _LINUX_LANDLOCK_HELPER, td, td, '0', td, '0', true_exe],
                    capture_output=True, timeout=5,
                )
                if proc.returncode == 0:
                    return 'linux_landlock_netns'
        except OSError:
            pass
    return None


def detect_sandbox_backend():
    """Return the active OS kernel sandbox backend name, or None if unavailable (fail-closed)."""
    global _LINUX_BACKEND_CACHE
    if os.name == 'nt':
        # Windows 10/11 AppContainer + Job Object is built into the OS kernel.
        return 'windows_appcontainer'
    sys_name = platform.system().lower()
    if sys_name == 'linux':
        with _LINUX_BACKEND_LOCK:
            if _LINUX_BACKEND_CACHE is None:
                _LINUX_BACKEND_CACHE = _probe_linux_backend() or ''
            return _LINUX_BACKEND_CACHE or None
    if sys_name == 'darwin':
        if os.path.isfile('/usr/bin/sandbox-exec'):
            return 'macos_seatbelt'
        return None
    return None


def launch_sandboxed_process(argv, cwd, workspace_root, job_tmp, log_path, env, *,
                             read_only=False, runtime_dirs=(), process_limit=32, hostname='gpu-sandbox', persona=None):
    """Launch a command strictly inside the host OS kernel sandbox (fail-closed)."""
    backend = detect_sandbox_backend()
    if not backend:
        raise ValueError(
            'No OS kernel sandbox backend is available on this host '
            '(requires Windows AppContainer, Linux bubblewrap/Landlock+netns, or macOS sandbox-exec).'
        )
    if backend == 'windows_appcontainer':
        return WindowsAppContainerProcess(
            argv, cwd, workspace_root, job_tmp, log_path, env,
            read_only=read_only, runtime_dirs=runtime_dirs, process_limit=process_limit,
        )
    return PosixKernelSandboxProcess(
        backend, argv, cwd, workspace_root, job_tmp, log_path, env,
        read_only=read_only, runtime_dirs=runtime_dirs, hostname=hostname, persona=persona,
    )
