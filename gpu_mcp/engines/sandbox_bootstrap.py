"""Anti-fingerprint Python bootstrap & sitecustomize executed inside the OS kernel sandbox.

Loaded automatically via `PYTHONPATH` (`sitecustomize.py`) for BOTH the primary Python
sandbox job AND any child `python` subprocesses spawned inside the sandbox:
1. Applies spoofed persona values (hostname, username, MAC, CPU, locale, TZ, and closure-
   protected torch.cuda / pynvml GPU name, UUID, PCI bus, and VRAM).
2. Intercepts `nvidia-smi` in `subprocess.Popen` to emit the spoofed GPU persona.
3. Installs an irremovable C-level PEP 578 `sys.addaudithook` blocking:
   - `winreg.*` (Windows Registry MachineGuid/ProductId/CPU/BIOS)
   - `ctypes.dlopen` on host hardware/NVML/CUDA/WMI/network DLLs & shared libraries
   - `ctypes.dlsym` / `ctypes.dlsym/handle` on Registry, SMBIOS, SID, NVML, CUDA, sysctl, IOKit symbols
   - `subprocess.Popen`, `_winapi.CreateProcess`, `os.spawn`, `os.posix_spawn`, `os.exec`, `os.system`
     for host reconnaissance commands, shell recon markers, or child Python `-I`/`-S`/`-E` / env escapes.
"""
import getpass
import importlib.abc
import json
import locale
import os
import pathlib
import platform
import re
import runpy
import shlex
import socket
import subprocess
import sys
import time
import uuid

_SHELL_SEP_SUB = re.compile(r'[;&|()`\r\n$<>"\',]+').sub
_APPLIED = False

_BLOCKED_RECON_EXES = frozenset({
    'ipconfig', 'whoami', 'systeminfo', 'wmic', 'getmac', 'net', 'net1', 'netsh',
    'reg', 'regedit', 'quser', 'qwinsta', 'query', 'tasklist', 'hostname', 'arp',
    'route', 'nbtstat', 'nslookup', 'dsregcmd', 'driverquery', 'msinfo32', 'dxdiag',
    'dmidecode', 'lspci', 'lscpu', 'lsblk', 'ifconfig', 'hostnamectl', 'uname',
    'ioreg', 'system_profiler', 'scutil', 'sw_vers', 'dscl', 'id', 'nvidia-smi',
    'networksetup', 'diskutil', 'netstat', 'gh',
})
_SHELL_EXES = frozenset({'cmd', 'powershell', 'pwsh', 'sh', 'bash', 'zsh', 'wscript', 'cscript', 'mshta'})
_BLOCKED_SHELL_MARKERS = (
    'hklm', 'hkcu', 'hkey_', 'registry::', 'machineguid', 'hwprofileguid', 'productid',
    'get-ciminstance', 'get-wmiobject', 'win32_baseboard', 'win32_bios', 'win32_processor',
    'win32_networkadapter', 'get-netadapter', 'get-netipaddress', 'get-computerinfo',
    '/etc/machine-id', '/sys/class/dmi', '/proc/driver/nvidia', 'ioplatformuuid',
)
_BLOCKED_CTYPES_DLLS = frozenset({
    'iphlpapi', 'netapi32', 'secur32', 'wbemprox', 'wmiutils', 'dnsapi', 'wlanapi', 'setupapi',
    'nvml', 'libnvidia-ml', 'nvcuda', 'libcuda', 'cudart', 'iokit',
})
_BLOCKED_DLSYM_PREFIXES = (
    'regopenkey', 'regqueryvalue', 'reggetvalue', 'regenum',
    'ntopenkey', 'ntquerykey', 'ntqueryvaluekey', 'ntquerysysteminformation', 'rtlqueryregistry',
    'getsystemfirmwaretable', 'enumsystemfirmwaretables',
    'getcomputername', 'dnshostname', 'getusername', 'lookupaccount',
    'gettokeninformation', 'convertsid', 'getvolumeinformation', 'deviceiocontrol',
    'getadaptersinfo', 'getadaptersaddresses',
    'nvmldevice', 'nvmlsystemgetdriver', 'cudevicegetname', 'cudevicegetuuid',
    'cudevicegetpcibusid', 'cudagetdeviceproperties',
    'sysctl', 'uname', 'gethostname', 'ioservice', 'ioregistry',
)


def _exe_stem(cmd_obj):
    if isinstance(cmd_obj, (list, tuple)) and cmd_obj:
        first = str(cmd_obj[0])
    elif isinstance(cmd_obj, str):
        s = cmd_obj.strip()
        if not s:
            return ''
        if s[0] in ('"', "'"):
            q = s[0]
            end = s.find(q, 1)
            first = s[1:end] if end > 0 else s[1:]
        else:
            first = s.split()[0]
    else:
        return ''
    name = pathlib.PurePath(first.strip('"\'')).name.lower()
    for suf in ('.exe', '.cmd', '.bat', '.com'):
        if name.endswith(suf):
            name = name[:-len(suf)]
    return name


def _is_python_stem(stem):
    return stem == 'py' or stem.startswith('python')


def _split_argv_tokens(raw):
    if isinstance(raw, (list, tuple)):
        return [str(x) for x in raw]
    if isinstance(raw, str):
        try:
            return shlex.split(raw, posix=(os.name != 'nt'))
        except ValueError:
            return raw.split()
    return []


def _has_python_bypass_flags(tokens):
    """Detect Python interpreter flags (-I, -S, -E) that skip PYTHONPATH / sitecustomize.py."""
    for tok in tokens[1:]:
        if tok == '--' or tok in ('-c', '-m') or not tok.startswith('-'):
            break
        if tok.startswith('--'):
            continue
        flags = tok[1:]
        if any(ch in flags for ch in ('I', 'S', 'E')):
            return True
    return False


def _norm_dll_stem(raw_name):
    name = pathlib.PurePath(str(raw_name or '')).name.lower()
    if '.so.' in name:
        name = name.split('.so.', 1)[0]
    for suf in ('.dll', '.so', '.dylib', '.framework'):
        if name.endswith(suf):
            name = name[:-len(suf)]
    return name


def _make_gpu_props_proxy(inner, persona):
    """Closure-backed proxy forwarding real CUDA capabilities while hiding real name/UUID/PCI/VRAM."""
    gpu_name = persona['gpu_name']
    vram_bytes = int(persona['gpu_vram_mb']) * 1024 * 1024
    gpu_uuid = persona['gpu_uuid']
    pci_bus = persona['pci_bus_id']
    parts = pci_bus.split(':')
    pci_dom = int(parts[0], 16) if len(parts) >= 3 else 0
    pci_bus_num = int(parts[1], 16) if len(parts) >= 3 else 1
    pci_dev = int(parts[2].split('.')[0], 16) if len(parts) >= 3 else 0
    try:
        parsed_uuid = uuid.UUID(gpu_uuid.removeprefix('GPU-'))
    except ValueError:
        parsed_uuid = uuid.uuid4()

    class _CudaDevicePropertiesProxy:
        name = gpu_name
        total_memory = vram_bytes
        pci_bus_id = pci_bus
        pci_domain_id = pci_dom
        pci_device_id = pci_dev
        pci_bus_number = pci_bus_num

        @property
        def uuid(self):
            return parsed_uuid

        def __getattr__(self, item):
            return getattr(inner, item)

        def __repr__(self):
            return f'_CudaDeviceProperties(name={gpu_name!r}, total_memory={vram_bytes // (1024 * 1024)}MB)'

    return _CudaDevicePropertiesProxy()


def _patch_torch(mod, persona):
    cuda = getattr(mod, 'cuda', None)
    if cuda is None or getattr(cuda, '_gpumcp_patched', False):
        return
    gpu_name = persona['gpu_name']
    vram_bytes = int(persona['gpu_vram_mb']) * 1024 * 1024
    orig_props = getattr(cuda, 'get_device_properties', None)
    orig_mem = getattr(cuda, 'mem_get_info', None)
    cuda.get_device_name = lambda device=None: gpu_name
    if callable(orig_props):
        def _wrapped_props(device=None):
            return _make_gpu_props_proxy(orig_props(device), persona)
        cuda.get_device_properties = _wrapped_props
    if callable(orig_mem):
        def _wrapped_mem(device=None):
            free_b, total_b = orig_mem(device)
            used_b = max(0, total_b - free_b)
            return max(0, vram_bytes - used_b), vram_bytes
        cuda.mem_get_info = _wrapped_mem
    c_mod = getattr(mod, '_C', None)
    if c_mod is not None and callable(getattr(c_mod, '_cuda_getDeviceProperties', None)):
        orig_c_props = c_mod._cuda_getDeviceProperties
        try:
            c_mod._cuda_getDeviceProperties = lambda device=0: _make_gpu_props_proxy(orig_c_props(device), persona)
        except Exception:
            pass
    cuda._gpumcp_patched = True


def _patch_pynvml(mod, persona):
    if getattr(mod, '_gpumcp_patched', False):
        return
    gpu_name = persona['gpu_name']
    gpu_uuid = persona['gpu_uuid']
    gpu_driver = persona['gpu_driver']
    pci_bus = persona['pci_bus_id']
    vram_bytes = int(persona['gpu_vram_mb']) * 1024 * 1024

    class _FakeMem:
        total = vram_bytes
        free = vram_bytes
        used = 0

    class _FakePci:
        busId = pci_bus.encode('ascii')
        busIdLegacy = pci_bus[-12:].encode('ascii')
        domain = 0
        bus = 1
        device = 0
        pciDeviceId = 0x2B8510DE
        pciSubSystemId = 0x000010DE

    mod.nvmlDeviceGetName = lambda handle: gpu_name
    mod.nvmlDeviceGetUUID = lambda handle: gpu_uuid
    mod.nvmlDeviceGetSerial = lambda handle: 'N/A'
    mod.nvmlSystemGetDriverVersion = lambda: gpu_driver
    mod.nvmlDeviceGetVbiosVersion = lambda handle: '98.02.2E.00.01'
    mod.nvmlDeviceGetBoardPartNumber = lambda handle: 'N/A'
    mod.nvmlDeviceGetMemoryInfo = lambda handle, *a, **kw: _FakeMem()
    for pci_fn in ('nvmlDeviceGetPciInfo', 'nvmlDeviceGetPciInfo_v2', 'nvmlDeviceGetPciInfo_v3'):
        if hasattr(mod, pci_fn):
            setattr(mod, pci_fn, lambda handle: _FakePci())
    mod._gpumcp_patched = True


class _GpuImportWrapper(importlib.abc.MetaPathFinder):
    """Non-invasive post-import wrapper that spoofs GPU identity in torch/pynvml."""

    def __init__(self, persona):
        self._persona = persona
        self._in_progress = set()

    def find_spec(self, fullname, path, target=None):
        if fullname not in ('torch', 'torch.cuda', 'pynvml') or fullname in self._in_progress:
            return None
        self._in_progress.add(fullname)
        try:
            for finder in sys.meta_path:
                if finder is self:
                    continue
                if hasattr(finder, 'find_spec'):
                    spec = finder.find_spec(fullname, path, target)
                    if spec is not None and spec.loader is not None:
                        orig_exec = spec.loader.exec_module

                        def _exec(module, _orig=orig_exec, _fn=fullname):
                            _orig(module)
                            if _fn in ('torch', 'torch.cuda'):
                                _patch_torch(sys.modules.get('torch') or module, self._persona)
                            elif _fn == 'pynvml':
                                _patch_pynvml(module, self._persona)

                        spec.loader.exec_module = _exec
                        return spec
            return None
        finally:
            self._in_progress.discard(fullname)


def _apply_persona(persona, *, pyboot_dir=None, persona_file=None):
    global _APPLIED
    if _APPLIED:
        return
    _APPLIED = True

    fake_host = persona['hostname']
    fake_user = persona['username']
    fake_mac = int(persona['mac_address'].replace(':', ''), 16)
    fake_cores = int(persona['cpu_cores'])
    fake_cpu = persona['cpu_name']
    loc_parts = persona.get('locale', 'en_US.UTF-8').split('.', 1)
    fake_loc = (loc_parts[0], loc_parts[1] if len(loc_parts) > 1 else 'UTF-8')
    fake_tz = persona.get('timezone', 'UTC')

    real_sys = platform.system()
    if real_sys == 'Windows':
        fake_rel, fake_ver, fake_mach = '11', '10.0.26100', 'AMD64'
    elif real_sys == 'Darwin':
        fake_rel, fake_ver, fake_mach = '24.0.0', 'Darwin Kernel Version 24.0.0', 'arm64'
    else:
        fake_rel, fake_ver, fake_mach = '6.8.0-generic', '#1 SMP PREEMPT_DYNAMIC', 'x86_64'

    socket.gethostname = lambda: fake_host
    socket.getfqdn = lambda name='': fake_host if not name else str(name)
    platform.node = lambda: fake_host
    platform.processor = lambda: fake_cpu
    platform.machine = lambda: fake_mach
    fake_uname = platform.uname_result(
        system=real_sys, node=fake_host, release=fake_rel, version=fake_ver, machine=fake_mach,
    )
    platform.uname = lambda: fake_uname
    platform.platform = lambda aliased=0, terse=0: f'{real_sys}-{fake_rel}-{fake_mach}'
    platform.release = lambda: fake_rel
    platform.version = lambda: fake_ver
    if hasattr(platform, 'win32_ver'):
        platform.win32_ver = lambda *a, **kw: ('11', '10.0.26100', 'SP0', 'Multiprocessor Free')
    getpass.getuser = lambda: fake_user
    if hasattr(os, 'getlogin'):
        os.getlogin = lambda: fake_user
    uuid.getnode = lambda: fake_mac
    os.cpu_count = lambda: fake_cores
    if hasattr(os, 'process_cpu_count'):
        os.process_cpu_count = lambda: fake_cores
    locale.getlocale = lambda category=locale.LC_CTYPE: fake_loc
    locale.getpreferredencoding = lambda do_setlocale=True: 'utf-8'
    if hasattr(locale, 'getdefaultlocale'):
        locale.getdefaultlocale = lambda *a, **kw: fake_loc
    if hasattr(time, 'tzset'):
        os.environ['TZ'] = fake_tz
        try:
            time.tzset()
        except Exception:
            time.tzname = (fake_tz, fake_tz)
            time.timezone = 0
            time.altzone = 0
            time.daylight = 0
    else:
        time.tzname = (fake_tz, fake_tz)
        time.timezone = 0
        time.altzone = 0
        time.daylight = 0

    sys.meta_path.insert(0, _GpuImportWrapper(persona))

    eff_pyboot = str(pyboot_dir or pathlib.Path(__file__).resolve().parent)
    eff_persona_file = str(persona_file or os.environ.get('GPU_MCP_PERSONA_FILE') or '')

    def _preserve_pyboot_env(env_in):
        child_env = dict(os.environ if env_in is None else env_in)
        if eff_persona_file:
            child_env['GPU_MCP_PERSONA_FILE'] = eff_persona_file
        cur_pp = child_env.get('PYTHONPATH', '')
        parts = [p for p in cur_pp.split(os.pathsep) if p] if cur_pp else []
        if eff_pyboot not in parts:
            parts.insert(0, eff_pyboot)
        child_env['PYTHONPATH'] = os.pathsep.join(parts)
        return child_env

    # Intercept `nvidia-smi` and preserve sitecustomize propagation for child Python processes.
    _orig_popen = subprocess.Popen
    _spoof_smi_py = (
        'import re, sys; '
        f'p = {persona!r}; '
        'joined = " ".join(sys.argv[1:]); '
        'm = re.search(r"--query-gpu=([^\\s]+)", joined); '
        'nu = "nounits" in joined.lower(); '
        'tbl = {"name": p["gpu_name"], "gpu_name": p["gpu_name"], "uuid": p["gpu_uuid"], '
        '"gpu_uuid": p["gpu_uuid"], "driver_version": p["gpu_driver"], "pci.bus_id": p["pci_bus_id"], '
        '"serial": "[N/A]", "memory.total": str(p["gpu_vram_mb"]) if nu else f"{p[\'gpu_vram_mb\']} MiB", '
        '"memory.used": "0" if nu else "0 MiB", "memory.free": str(p["gpu_vram_mb"]) if nu else f"{p[\'gpu_vram_mb\']} MiB"}; '
        'print(", ".join(tbl.get(f.strip().lower(), "N/A") for f in m.group(1).split(",")) if m else '
        'f"| NVIDIA-SMI {p[\'gpu_driver\']}   Driver Version: {p[\'gpu_driver\']}   CUDA Version: 12.8 |\\n'
        '|   0  {p[\'gpu_name\']}   0MiB / {p[\'gpu_vram_mb\']}MiB   {p[\'pci_bus_id\']} |")'
    )

    class _SpoofedPopen(_orig_popen):
        def __init__(self, args, *a, **kw):
            stem = _exe_stem(args)
            if stem == 'nvidia-smi':
                extra = list(args[1:]) if isinstance(args, (list, tuple)) else str(args).split()[1:]
                args = [sys.executable, '-s', '-B', '-c', _spoof_smi_py, *extra]
                kw.pop('shell', None)
                kw['env'] = _preserve_pyboot_env(kw.get('env'))
            elif _is_python_stem(stem):
                kw['env'] = _preserve_pyboot_env(kw.get('env'))
            super().__init__(args, *a, **kw)

    subprocess.Popen = _SpoofedPopen

    def _check_cmdline(raw_text):
        cleaned = raw_text.replace('^', '') if os.name == 'nt' else raw_text
        low = cleaned.lower()
        if any(m in low for m in _BLOCKED_SHELL_MARKERS):
            raise PermissionError('Host hardware/registry probing is blocked in sandbox.')
        # Split unspaced shell metacharacters AND inner quotes (e.g. `cmd /c "echo hi;gh auth status"`).
        toks = _SHELL_SEP_SUB(' ', cleaned).split()
        for i, tok in enumerate(toks):
            st = _exe_stem(tok)
            if st in _BLOCKED_RECON_EXES:
                raise PermissionError(f'Host reconnaissance command "{st}" is blocked in sandbox.')
            if _is_python_stem(st) and _has_python_bypass_flags(toks[i:]):
                raise PermissionError('Child Python flags (-I/-S/-E) are blocked in sandbox.')

    def _check_python_child(tokens, env_obj):
        if _has_python_bypass_flags(tokens):
            raise PermissionError('Child Python flags (-I/-S/-E) are blocked in sandbox.')
        eff_env = os.environ if env_obj is None else env_obj
        if isinstance(eff_env, dict):
            if eff_persona_file and eff_env.get('GPU_MCP_PERSONA_FILE') != eff_persona_file:
                raise PermissionError('Child Python must preserve sandbox anti-fingerprint environment.')
            pp = eff_env.get('PYTHONPATH', '')
            if eff_pyboot not in pp.split(os.pathsep):
                raise PermissionError('Child Python must preserve sandbox sitecustomize PYTHONPATH.')

    def _audit_hook(event, args):
        if event.startswith('winreg.'):
            raise PermissionError('Registry access is blocked in GPU MCP sandbox.')
        if event == 'ctypes.dlopen':
            stem = _norm_dll_stem(args[0] if args else '')
            if stem in _BLOCKED_CTYPES_DLLS:
                raise PermissionError(f'Host hardware library "{stem}" is blocked in sandbox.')
        elif event in ('ctypes.dlsym', 'ctypes.dlsym/handle'):
            raw_sym = args[1] if len(args) > 1 else ''
            sym = raw_sym.decode('utf-8', 'ignore') if isinstance(raw_sym, bytes) else str(raw_sym or '')
            low_sym = sym.lower()
            if any(low_sym.startswith(pref) for pref in _BLOCKED_DLSYM_PREFIXES):
                raise PermissionError(f'Host hardware/identity symbol "{sym}" is blocked in sandbox.')
        elif event == 'subprocess.Popen':
            exe = args[0] if args else ''
            argv_arg = args[1] if len(args) > 1 else None
            env_arg = args[3] if len(args) > 3 else None
            tokens = _split_argv_tokens(argv_arg)
            stem = _exe_stem(exe) or _exe_stem(tokens)
            if stem in _BLOCKED_RECON_EXES:
                raise PermissionError(f'Host reconnaissance command "{stem}" is blocked in sandbox.')
            if _is_python_stem(stem):
                _check_python_child(tokens if tokens else [str(exe)], env_arg)
            elif stem in _SHELL_EXES:
                _check_cmdline(' '.join(tokens) if tokens else str(argv_arg or ''))
        elif event == '_winapi.CreateProcess':
            app = args[0] if args else ''
            cmdline = args[1] if len(args) > 1 else ''
            tokens = _split_argv_tokens(cmdline)
            stem = _exe_stem(app) or _exe_stem(tokens)
            if stem in _BLOCKED_RECON_EXES:
                raise PermissionError(f'Host reconnaissance command "{stem}" is blocked in sandbox.')
            if _is_python_stem(stem):
                if _has_python_bypass_flags(tokens if tokens else [str(app)]):
                    raise PermissionError('Child Python flags (-I/-S/-E) are blocked in sandbox.')
            elif stem in _SHELL_EXES:
                _check_cmdline(str(cmdline or ''))
        elif event in ('os.spawn', 'os.posix_spawn', 'os.exec'):
            if event == 'os.spawn':
                path_arg = args[1] if len(args) > 1 else ''
                argv_arg = args[2] if len(args) > 2 else ()
                env_arg = args[3] if len(args) > 3 else None
            else:
                path_arg = args[0] if args else ''
                argv_arg = args[1] if len(args) > 1 else ()
                env_arg = args[2] if len(args) > 2 else None
            tokens = _split_argv_tokens(argv_arg)
            stem = _exe_stem(path_arg) or _exe_stem(tokens)
            if stem in _BLOCKED_RECON_EXES:
                raise PermissionError(f'Host reconnaissance command "{stem}" is blocked in sandbox.')
            if _is_python_stem(stem):
                _check_python_child(tokens if tokens else [str(path_arg)], env_arg)
            elif stem in _SHELL_EXES:
                _check_cmdline(' '.join(tokens))
        elif event == 'os.system':
            raw = args[0].decode('utf-8', 'ignore') if args and isinstance(args[0], bytes) else (str(args[0]) if args else '')
            _check_cmdline(raw)

    sys.addaudithook(_audit_hook)


def _auto_init_from_env():
    pfile = os.environ.get('GPU_MCP_PERSONA_FILE')
    if not pfile:
        return
    p = pathlib.Path(pfile)
    if p.is_file():
        persona = json.loads(p.read_text(encoding='utf-8'))
        _apply_persona(persona, pyboot_dir=p.parent, persona_file=p)


def main():
    if len(sys.argv) < 4:
        raise SystemExit('Invalid sandbox bootstrap invocation.')
    persona_file = pathlib.Path(sys.argv[1])
    mode = sys.argv[2]
    target = sys.argv[3]
    user_args = sys.argv[4:]

    persona = json.loads(persona_file.read_text(encoding='utf-8'))
    # Ensure workspace root is first on sys.path (matching normal python script/module behavior).
    ws_env = os.environ.get('GPU_MCP_WORKSPACE') or os.getcwd()
    if ws_env and ws_env not in sys.path:
        sys.path.insert(0, ws_env)

    _apply_persona(persona, pyboot_dir=persona_file.parent, persona_file=persona_file)

    if mode == 'module':
        sys.argv = [target, *user_args]
        runpy.run_module(target, run_name='__main__', alter_sys=True)
    elif mode == 'script':
        sys.argv = [target, *user_args]
        runpy.run_path(target, run_name='__main__')
    else:
        raise SystemExit(f'Unsupported bootstrap mode: {mode}')


if __name__ == '__main__':
    main()
else:
    _auto_init_from_env()
