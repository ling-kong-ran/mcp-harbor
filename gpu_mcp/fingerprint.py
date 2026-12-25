"""Cross-platform host fingerprint vault and random/custom device spoofing persona engine.

Protects the real host's hardware & OS identity from leaking to remote MCP clients:
  1. `HostFingerprintVault`: probes real host identifiers once into memory (never written to
     disk or exposed remotely) — hostname, username, domain, Windows MachineGuid/ProductId/
     HwProfileGuid/SID/CPU/BIOS, Linux machine-id/DMI, macOS IOPlatformUUID, NVIDIA GPU
     exact name (e.g. RTX 5090 D) / UUID / serial / PCI bus, MAC address, local timezone &
     locale, plus registered host config/data/engine/approved directories.
  2. Device Persona (`mode`: 'random' | 'custom', `strategy`: 'spoof' | 'redact'):
     generates or validates a coherent non-regional workstation persona (e.g. spoofing
     an RTX 5090 D as global `NVIDIA GeForce RTX 5090`, neutral hostname, UTC, en_US.UTF-8,
     random GPU UUID, random Machine ID, locally-administered MAC).
"""
import base64
import copy
import datetime
import locale
import os
import pathlib
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

GPU_PRESETS = (
    {'name': 'NVIDIA GeForce RTX 5090', 'vram_mb': 32768, 'driver': '572.60'},
    {'name': 'NVIDIA GeForce RTX 5080', 'vram_mb': 16384, 'driver': '572.60'},
    {'name': 'NVIDIA GeForce RTX 4090', 'vram_mb': 24576, 'driver': '566.36'},
    {'name': 'NVIDIA RTX 6000 Ada Generation', 'vram_mb': 49152, 'driver': '566.36'},
    {'name': 'NVIDIA L40S', 'vram_mb': 49152, 'driver': '565.57'},
    {'name': 'NVIDIA GeForce RTX 4080 SUPER', 'vram_mb': 16384, 'driver': '566.36'},
)

CPU_PRESETS = (
    {'name': 'AMD Ryzen 9 9950X 16-Core Processor', 'cores': 16, 'ram_gb': 64},
    {'name': 'AMD Ryzen 9 7950X 16-Core Processor', 'cores': 16, 'ram_gb': 64},
    {'name': 'Intel(R) Core(TM) i9-14900K', 'cores': 24, 'ram_gb': 64},
    {'name': 'Intel(R) Core(TM) Ultra 9 285K', 'cores': 24, 'ram_gb': 128},
    {'name': 'AMD Ryzen Threadripper 7960X 24-Core Processor', 'cores': 24, 'ram_gb': 128},
)

USER_PRESETS = ('builder', 'render', 'worker', 'studio', 'devbox', 'pipeline')
TIMEZONE_PRESETS = ('UTC', 'America/Los_Angeles', 'America/New_York', 'Europe/London', 'Europe/Frankfurt')
LOCALE_PRESETS = ('en_US.UTF-8', 'en_GB.UTF-8')

# Common system/generic words that must NEVER be globally substituted as standalone tokens
# in JSON keys/values (prevents corrupting e.g. "render" or "root" on Linux/Windows hosts).
GENERIC_ACCOUNT_WORDS = frozenset({
    'root', 'user', 'users', 'admin', 'administrator', 'guest', 'default', 'public',
    'owner', 'system', 'local', 'test', 'dev', 'work', 'code', 'main', 'data', 'node',
    'app', 'gpu', 'cpu', 'render', 'studio', 'builder', 'worker', 'pipeline', 'devbox',
    'runner', 'docker', 'ubuntu', 'debian', 'fedora', 'centos', 'linux', 'macos',
    'windows', 'server', 'client', 'host', 'peer', 'localhost',
})

_SAFE_TEXT_RE = re.compile(r'^[A-Za-z0-9 _.,:/@()+-]{1,120}$')
_HOSTNAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{1,62}$')
_USERNAME_RE = re.compile(r'^[a-zA-Z][a-zA-Z0-9_-]{1,31}$')
_UUID_LIKE_RE = re.compile(r'^[A-Za-z0-9-]{8,64}$')
_MAC_RE = re.compile(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')
_PCI_RE = re.compile(r'^[0-9a-fA-F]{4,8}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$')
_DRIVER_RE = re.compile(r'^[0-9]{2,4}\.[0-9]{1,4}(?:\.[0-9]{1,4})?$')
_TZ_RE = re.compile(r'^(?:UTC|GMT|[A-Za-z]+/[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)?)$')
_LOCALE_RE = re.compile(r'^[a-z]{2}_[A-Z]{2}(?:\.[A-Za-z0-9_-]+)?$')


def _random_local_mac():
    """Generate a locally-administered unicast MAC address (02:xx:xx:xx:xx:xx)."""
    raw = bytearray(secrets.token_bytes(6))
    raw[0] = (raw[0] & 0xFC) | 0x02
    return ':'.join(f'{b:02x}' for b in raw)


def generate_random_persona(*, gpu_name=None, strategy='spoof', mode='random'):
    """Generate a coherent, non-regional global workstation device persona."""
    if strategy not in ('spoof', 'redact'):
        strategy = 'spoof'
    if mode not in ('random', 'custom'):
        mode = 'random'
    if gpu_name:
        matched = next((g for g in GPU_PRESETS if g['name'].lower() == str(gpu_name).strip().lower()), None)
        gpu = matched or {'name': str(gpu_name).strip()[:120], 'vram_mb': 32768, 'driver': '572.60'}
    else:
        gpu = secrets.choice(GPU_PRESETS)
    cpu = secrets.choice(CPU_PRESETS)
    bus_slot = secrets.choice(('01', '02', '03', '04', '06', '08', '0a'))
    return {
        'mode': mode,
        'strategy': strategy,
        'gpu_name': gpu['name'],
        'gpu_vram_mb': int(gpu['vram_mb']),
        'gpu_uuid': 'GPU-' + str(uuid.uuid4()),
        'gpu_driver': gpu['driver'],
        'pci_bus_id': f'00000000:{bus_slot}:00.0',
        'cpu_name': cpu['name'],
        'cpu_cores': int(cpu['cores']),
        'ram_gb': int(cpu['ram_gb']),
        'hostname': 'WS-' + secrets.token_hex(4).upper(),
        'username': secrets.choice(USER_PRESETS),
        'machine_id': str(uuid.uuid4()),
        'mac_address': _random_local_mac(),
        'timezone': 'UTC',
        'locale': 'en_US.UTF-8',
    }


def validate_device_profile(raw, *, fallback=None):
    """Validate and normalize a random or custom device spoofing profile."""
    if not isinstance(raw, dict):
        raise ValueError('device_profile must be a JSON object.')
    base = copy.deepcopy(fallback) if isinstance(fallback, dict) else generate_random_persona(
        gpu_name='NVIDIA GeForce RTX 5090', strategy='spoof', mode='random',
    )
    merged = {**base, **{k: v for k, v in raw.items() if v is not None}}

    mode = str(merged.get('mode') or 'random').strip().lower()
    if mode not in ('random', 'custom'):
        raise ValueError('device_profile.mode must be "random" or "custom".')

    strategy = str(merged.get('strategy') or 'spoof').strip().lower()
    if strategy not in ('spoof', 'redact'):
        raise ValueError('device_profile.strategy must be "spoof" or "redact".')

    def _clean_text(field, pattern, err):
        val = str(merged.get(field) or '').strip()
        if not val or not pattern.fullmatch(val):
            raise ValueError(err)
        return val

    def _clean_int(field, lo, hi):
        val = merged.get(field)
        if isinstance(val, str) and val.strip().isdigit():
            val = int(val.strip())
        if type(val) is not int or not (lo <= val <= hi):
            raise ValueError(f'device_profile.{field} must be an integer between {lo} and {hi}.')
        return val

    mac_raw = str(merged.get('mac_address') or '').strip().replace('-', ':').lower()
    if not _MAC_RE.fullmatch(mac_raw):
        raise ValueError('device_profile.mac_address must look like 02:aa:bb:cc:dd:ee.')

    return {
        'mode': mode,
        'strategy': strategy,
        'gpu_name': _clean_text('gpu_name', _SAFE_TEXT_RE, 'Invalid gpu_name (1..120 safe characters).'),
        'gpu_vram_mb': _clean_int('gpu_vram_mb', 1024, 1048576),
        'gpu_uuid': _clean_text('gpu_uuid', _UUID_LIKE_RE, 'Invalid gpu_uuid (expected GPU-<uuid>).'),
        'gpu_driver': _clean_text('gpu_driver', _DRIVER_RE, 'Invalid gpu_driver (expected e.g. 572.60).'),
        'pci_bus_id': _clean_text('pci_bus_id', _PCI_RE, 'Invalid pci_bus_id (expected e.g. 00000000:01:00.0).').lower(),
        'cpu_name': _clean_text('cpu_name', _SAFE_TEXT_RE, 'Invalid cpu_name (1..120 safe characters).'),
        'cpu_cores': _clean_int('cpu_cores', 1, 256),
        'ram_gb': _clean_int('ram_gb', 4, 4096),
        'hostname': _clean_text('hostname', _HOSTNAME_RE, 'Invalid hostname (2..63 letters/digits/-/_).'),
        'username': _clean_text('username', _USERNAME_RE, 'Invalid username (2..32 letters/digits/-/_).'),
        'machine_id': _clean_text('machine_id', _UUID_LIKE_RE, 'Invalid machine_id (8..64 alphanumeric/hyphen chars).'),
        'mac_address': mac_raw,
        'timezone': _clean_text('timezone', _TZ_RE, 'Invalid timezone (e.g. UTC or America/Los_Angeles).'),
        'locale': _clean_text('locale', _LOCALE_RE, 'Invalid locale (e.g. en_US.UTF-8).'),
    }


# --- Active Persona Registry (process-level, thread-safe; None -> strict redact mode) ---

_PROFILE_LOCK = threading.RLock()
_ACTIVE_PROFILE = None


def set_active_device_profile(profile):
    """Set or clear the live device spoofing profile used by privacy & sandbox boundaries."""
    global _ACTIVE_PROFILE
    with _PROFILE_LOCK:
        _ACTIVE_PROFILE = copy.deepcopy(validate_device_profile(profile)) if profile is not None else None


def get_active_device_profile():
    with _PROFILE_LOCK:
        return copy.deepcopy(_ACTIVE_PROFILE) if _ACTIVE_PROFILE is not None else None


# --- Dynamic In-Memory Host Fingerprint Vault (NEVER serialized or exposed remotely) ---

def _win_current_user_sid():
    """Query current Windows user SID via Win32 advapi32 without spawning a subprocess."""
    if os.name != 'nt':
        return ''
    try:
        import ctypes
        import ctypes.wintypes as _w

        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        kernel32.GetCurrentProcess.restype = _w.HANDLE
        kernel32.CloseHandle.argtypes = [_w.HANDLE]
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        advapi32.OpenProcessToken.argtypes = [_w.HANDLE, _w.DWORD, ctypes.POINTER(_w.HANDLE)]
        advapi32.OpenProcessToken.restype = _w.BOOL
        advapi32.GetTokenInformation.argtypes = [_w.HANDLE, _w.DWORD, ctypes.c_void_p, _w.DWORD, ctypes.POINTER(_w.DWORD)]
        advapi32.GetTokenInformation.restype = _w.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_w.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = _w.BOOL

        tok = _w.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
            return ''
        try:
            needed = _w.DWORD(0)
            advapi32.GetTokenInformation(tok, 1, None, 0, ctypes.byref(needed))  # TokenUser = 1
            if not needed.value:
                return ''
            buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(tok, 1, buf, needed.value, ctypes.byref(needed)):
                return ''
            psid = ctypes.c_void_p.from_buffer_copy(buf.raw[:ctypes.sizeof(ctypes.c_void_p)])
            str_sid = _w.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(str_sid)):
                return ''
            try:
                return str_sid.value or ''
            finally:
                kernel32.LocalFree(str_sid)
        finally:
            kernel32.CloseHandle(tok)
    except Exception:
        return ''


def _probe_nvidia_host_gpu():
    """Best-effort single read of real local NVIDIA GPU identifiers into the private vault."""
    exe = shutil.which('nvidia-smi')
    if not exe and os.name == 'nt':
        cand = r'C:\Windows\System32\nvidia-smi.exe'
        if os.path.isfile(cand):
            exe = cand
    if not exe:
        return []
    try:
        proc = subprocess.run(
            [exe, '--query-gpu=name,uuid,serial,pci.bus_id,driver_version,memory.total', '--format=csv,noheader'],
            capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=3,
            creationflags=0x08000000 if os.name == 'nt' else 0,
        )
        if proc.returncode != 0:
            return []
        rows = []
        for line in proc.stdout.splitlines():
            parts = [p.strip() for p in line.split(',')]
            if len(parts) >= 6:
                rows.append({
                    'name': parts[0],
                    'uuid': parts[1],
                    'serial': '' if 'N/A' in parts[2].upper() else parts[2],
                    'pci_bus_id': parts[3],
                    'driver_version': parts[4],
                    'memory_total': parts[5],
                })
        return rows
    except Exception:
        return []


def _encoded_variants(secret):
    """Compute common encoded forms (base64, utf-16le base64, url-encoded, hex) for anti-exfil."""
    s = (secret or '').strip()
    if len(s) < 8:
        return set()
    variants = set()
    raw = s.encode('utf-8', errors='ignore')
    for enc in (
        base64.b64encode(raw).decode('ascii').rstrip('='),
        base64.urlsafe_b64encode(raw).decode('ascii').rstrip('='),
        base64.b64encode(s.encode('utf-16le', errors='ignore')).decode('ascii').rstrip('='),
        raw.hex(),
    ):
        if len(enc) >= 10:
            variants.add(enc)
    q = urllib.parse.quote(s, safe='')
    if q != s and len(q) >= 10:
        variants.add(q)
    return variants


class HostFingerprintVault:
    """Private in-memory catalog of the real host's identifying strings & hardware IDs."""

    def __init__(self):
        self._lock = threading.RLock()
        self._initialized = False
        self.hostnames = set()
        self.usernames = set()
        self.gpu_names = set()
        self.gpu_uuids = set()
        self.gpu_serials = set()
        self.pci_bus_ids = set()
        self.vram_labels = set()
        self.cpu_names = set()
        self.machine_ids = set()
        self.hardware_ids = set()
        self.sids = set()
        self.macs = set()
        self.tz_names = set()
        self.locale_names = set()
        self.host_paths = set()
        self.encoded_secrets = set()

    def _add(self, target, value, *, min_len=3, track_encoded=False):
        v = (value or '').strip()
        if len(v) < min_len:
            return
        if v.upper() in ('N/A', 'NONE', 'DEFAULT', 'TO BE FILLED BY O.E.M.', 'SYSTEM PRODUCT NAME', 'SYSTEM MANUFACTURER', 'UNKNOWN'):
            return
        target.add(v)
        if track_encoded and len(v) >= 8:
            self.encoded_secrets.update(_encoded_variants(v))

    def ensure_loaded(self):
        with self._lock:
            if self._initialized:
                return
            self._initialized = True
            self._collect()

    def register_host_paths(self, paths):
        self.ensure_loaded()
        with self._lock:
            for raw in paths or ():
                if not raw:
                    continue
                try:
                    p = str(pathlib.Path(raw).resolve())
                except OSError:
                    p = str(raw).strip()
                if len(p) >= 4:
                    self.host_paths.add(p)
                    self.host_paths.add(p.replace('\\', '/'))

    def _collect(self):
        # 1. Hostnames, domains, usernames (skip generic account words as bare standalone tokens;
        # their home paths remain registered in host_paths and caught by WIN_PATH_RE/POSIX_HOME_RE).
        for h in (socket.gethostname(), platform.node(), os.environ.get('COMPUTERNAME', ''),
                  os.environ.get('USERDOMAIN', ''), os.environ.get('LOGONSERVER', '').lstrip('\\')):
            hv = (h or '').strip()
            if hv.lower() not in GENERIC_ACCOUNT_WORDS:
                self._add(self.hostnames, hv, min_len=3, track_encoded=(len(hv) >= 6))
        try:
            fqdn = socket.getfqdn()
            if fqdn and fqdn.lower() not in ('localhost', 'localhost.localdomain') and fqdn.lower() not in GENERIC_ACCOUNT_WORDS:
                self._add(self.hostnames, fqdn, min_len=4, track_encoded=(len(fqdn) >= 8))
        except OSError:
            pass
        for u in (os.environ.get('USERNAME', ''), os.environ.get('USER', ''), pathlib.Path.home().name):
            uv = (u or '').strip()
            if uv.lower() not in GENERIC_ACCOUNT_WORDS:
                self._add(self.usernames, uv, min_len=3, track_encoded=False)
        # Also collect host ~/.gitconfig [user] name/email so git log/show cannot leak host identity.
        try:
            gitconfig = pathlib.Path.home() / '.gitconfig'
            if gitconfig.is_file() and gitconfig.stat().st_size <= 64 * 1024:
                in_user = False
                for raw_ln in gitconfig.read_text(encoding='utf-8', errors='replace').splitlines():
                    ln = raw_ln.strip()
                    if not ln or ln.startswith(('#', ';')):
                        continue
                    if ln.startswith('['):
                        in_user = ln.lower().startswith('[user]')
                        continue
                    if in_user and '=' in ln:
                        gk, gv = ln.split('=', 1)
                        gk = gk.strip().lower()
                        gv = gv.split('#', 1)[0].split(';', 1)[0].strip().strip('"').strip()
                        if gk == 'name' and gv.lower() not in GENERIC_ACCOUNT_WORDS:
                            self._add(self.usernames, gv, min_len=3, track_encoded=False)
                        elif gk == 'email' and '@' in gv:
                            self._add(self.hardware_ids, gv, min_len=5, track_encoded=True)
        except OSError:
            pass
        self.register_host_paths([pathlib.Path.home()])

        # 2. Local MAC from uuid.getnode()
        try:
            node = uuid.getnode()
            # Bit 40 (multicast) set means random synthetic MAC rather than real NIC hardware address.
            if (node >> 40) & 1 == 0 and node != 0:
                hx = f'{node:012x}'
                colon = ':'.join(hx[i:i + 2] for i in range(0, 12, 2))
                dash = '-'.join(hx[i:i + 2] for i in range(0, 12, 2))
                self._add(self.macs, colon, min_len=12, track_encoded=True)
                self._add(self.macs, dash, min_len=12, track_encoded=True)
                self._add(self.macs, hx, min_len=12, track_encoded=False)
        except Exception:
            pass

        # 3. Local non-UTC timezone & non-English locale strings
        try:
            for tz in time.tzname:
                if tz and tz.upper() not in ('UTC', 'GMT', 'COORDINATED UNIVERSAL TIME'):
                    self._add(self.tz_names, tz, min_len=3)
        except Exception:
            pass
        try:
            tz_now = datetime.datetime.now().astimezone().tzname()
            if tz_now and tz_now.upper() not in ('UTC', 'GMT'):
                self._add(self.tz_names, tz_now, min_len=3)
        except Exception:
            pass
        try:
            loc, enc = locale.getlocale()
            if loc and not loc.lower().startswith(('c', 'posix', 'en_us', 'english_united states')):
                self._add(self.locale_names, loc, min_len=4)
            if enc and enc.lower() in ('936', 'cp936', 'gbk', 'gb18030', '950', 'cp950', 'big5', '932', 'cp932', '949', 'cp949'):
                self._add(self.locale_names, f'cp{enc}' if enc.isdigit() else enc, min_len=3)
        except Exception:
            pass

        # 4. OS-specific hardware / machine IDs
        if os.name == 'nt':
            try:
                import winreg
                reg_queries = (
                    (r'SOFTWARE\Microsoft\Cryptography', 'MachineGuid', self.machine_ids, True),
                    (r'SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001', 'HwProfileGuid', self.hardware_ids, True),
                    (r'SOFTWARE\Microsoft\Windows NT\CurrentVersion', 'ProductId', self.hardware_ids, True),
                    (r'HARDWARE\DESCRIPTION\System\CentralProcessor\0', 'ProcessorNameString', self.cpu_names, True),
                    (r'HARDWARE\DESCRIPTION\System\BIOS', 'SystemProductName', self.hardware_ids, False),
                    (r'HARDWARE\DESCRIPTION\System\BIOS', 'BaseBoardProduct', self.hardware_ids, False),
                    (r'HARDWARE\DESCRIPTION\System\BIOS', 'BIOSVersion', self.hardware_ids, False),
                )
                for subkey, valname, dest, enc_flag in reg_queries:
                    try:
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as k:
                            val, _ = winreg.QueryValueEx(k, valname)
                            if isinstance(val, str):
                                self._add(dest, val.strip('{} '), min_len=4, track_encoded=enc_flag)
                    except OSError:
                        pass
            except ImportError:
                pass
            sid = _win_current_user_sid()
            if sid.startswith('S-1-5-21-'):
                self._add(self.sids, sid, min_len=12, track_encoded=True)
                parts = sid.split('-')
                if len(parts) >= 7:
                    dom_sid = '-'.join(parts[:7])
                    self._add(self.sids, dom_sid, min_len=12, track_encoded=True)
        elif sys.platform.startswith('linux'):
            for mid_path in ('/etc/machine-id', '/var/lib/dbus/machine-id'):
                try:
                    self._add(self.machine_ids, pathlib.Path(mid_path).read_text(encoding='ascii', errors='ignore'), min_len=8, track_encoded=True)
                except OSError:
                    pass
            for dmi_path in ('/sys/class/dmi/id/product_uuid', '/sys/class/dmi/id/board_serial', '/sys/class/dmi/id/product_serial'):
                try:
                    self._add(self.hardware_ids, pathlib.Path(dmi_path).read_text(encoding='ascii', errors='ignore'), min_len=6, track_encoded=True)
                except OSError:
                    pass
            try:
                for line in pathlib.Path('/proc/cpuinfo').read_text(encoding='utf-8', errors='ignore').splitlines():
                    if line.lower().startswith('model name') and ':' in line:
                        self._add(self.cpu_names, line.split(':', 1)[1], min_len=6, track_encoded=False)
                        break
            except OSError:
                pass
        elif sys.platform == 'darwin':
            try:
                out = subprocess.check_output(['/usr/sbin/ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'], text=True, timeout=2)
                for key, dest in (('IOPlatformUUID', self.machine_ids), ('IOPlatformSerialNumber', self.hardware_ids)):
                    m = re.search(rf'"{key}"\s*=\s*"([^"]+)"', out)
                    if m:
                        self._add(dest, m.group(1), min_len=6, track_encoded=True)
            except Exception:
                pass
            try:
                brand = subprocess.check_output(['/usr/sbin/sysctl', '-n', 'machdep.cpu.brand_string'], text=True, timeout=2)
                self._add(self.cpu_names, brand, min_len=6, track_encoded=False)
            except Exception:
                pass

        # 5. Real NVIDIA GPU fingerprints (model including regional suffix like 5090 D, UUID, serial, PCI bus)
        for gpu in _probe_nvidia_host_gpu():
            gname = gpu['name']
            self._add(self.gpu_names, gname, min_len=5, track_encoded=True)
            # Also capture shortened variants like "RTX 5090 D" / "5090 D" / "5090D" so partial prints never leak regional SKUs!
            short = re.sub(r'(?i)^(?:NVIDIA\s+)?(?:GeForce\s+)?', '', gname).strip()
            if len(short) >= 5:
                self._add(self.gpu_names, short, min_len=5, track_encoded=True)
            m_reg = re.search(r'(?i)\b(RTX\s*\d{3,4})\s*([DF]|DD)\b', gname)
            if m_reg:
                num = re.sub(r'\s+', ' ', m_reg.group(1))
                suf = m_reg.group(2)
                self._add(self.gpu_names, f'{num} {suf}', min_len=5, track_encoded=True)
                self._add(self.gpu_names, f'{num}{suf}', min_len=5, track_encoded=True)
                digits = re.search(r'\d{3,4}', num).group(0)
                self._add(self.gpu_names, f'{digits} {suf}', min_len=5, track_encoded=False)
                self._add(self.gpu_names, f'{digits}{suf}', min_len=5, track_encoded=False)
            self._add(self.gpu_uuids, gpu['uuid'], min_len=8, track_encoded=True)
            self._add(self.gpu_serials, gpu['serial'], min_len=6, track_encoded=True)
            self._add(self.pci_bus_ids, gpu['pci_bus_id'], min_len=7, track_encoded=False)
            mem_raw = gpu['memory_total'].strip()
            if mem_raw and re.match(r'^\d{4,6}\s*MiB$', mem_raw, re.I):
                self._add(self.vram_labels, mem_raw, min_len=6)


_VAULT = HostFingerprintVault()


def get_host_vault():
    _VAULT.ensure_loaded()
    return _VAULT


def register_host_paths(paths):
    _VAULT.register_host_paths(paths)
