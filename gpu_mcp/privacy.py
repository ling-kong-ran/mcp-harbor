"""Precision OPSEC redaction, device persona spoofing, and media/GLB metadata stripping.

Removes or spoofs host identity, hardware fingerprints (GPU regional SKU like RTX 5090 D,
GPU UUID, CPU, MachineGuid, Windows SID, MAC, BIOS/board serials, PCI bus), local paths,
IPs, credentials, and host timezone/locale hints at the remote boundary while preserving
actionable compiler/tool diagnostics and safe color-space image chunks.
"""
import base64
import datetime
import ipaddress
import json
import re
import struct
import zlib

from gpu_mcp.fingerprint import get_active_device_profile, get_host_vault

PRIVATE_KEYS = frozenset({
    'computername', 'machinename', 'hostname', 'username', 'ownername',
    'userdomain', 'logonserver', 'registeredowner', 'registeredorganization',
    'machineid', 'machineguid', 'hardwareid', 'serialnumber', 'motherboardserial',
    'hwprofileguid', 'productid', 'productkey', 'windowsproductid', 'biosuuid',
    'diskserial', 'volumeserial', 'usersid', 'machinesid', 'smbios',
    'motherboard', 'baseboard', 'biosversion', 'processorid', 'cpuid',
    'publicip', 'privateip', 'localip', 'remoteip', 'clientip', 'serverip',
    'ipaddress', 'ipaddresses', 'macaddress', 'macaddresses', 'hwaddr',
    'networkinterfaces', 'networkadapters', 'defaultgateway', 'subnetmask',
    'dnsservers', 'dnsserver', 'nameservers', 'nameserver', 'dnssuffix',
    'gpumodel', 'gpuname', 'gpuinfo', 'gpuvendor', 'gpudriver', 'gpumemory', 'gpuuuid',
    'deviceuuid', 'driverversion', 'cudaversion', 'pcibusid', 'pcideviceid',
    'graphicsdevicename', 'graphicsdevicevendor', 'graphicsdeviceid',
    'graphicsmemorysize', 'graphicsdriverversion', 'videocardname', 'adaptername',
    'vram', 'vramtotal', 'vramtotalmb', 'vramusedmb', 'vramfreemb',
    'cpumodel', 'cpuname', 'cpumodelname', 'processorname', 'cpucount',
    'logicalprocessors', 'physicalcores', 'hardwaremodel', 'hardwarespecs',
    'systeminfo', 'systeminformation', 'systemmemorysize',
    'totalram', 'physicalmemory', 'ramtotalgb', 'ramavailgb', 'ramfreegb',
    'memtotal', 'memavail', 'memfree', 'osbuild', 'osversion', 'osname',
    'kernelversion', 'kernelbackend', 'displayname', 'installdate', 'boottime',
    'accountemail', 'email', 'phonenumber', 'accountregion', 'clientregion',
    'countrycode', 'geolocation', 'geoip', 'systemlocale', 'oslocale',
    'uiculture', 'codepage', 'activecodepage',
    'timezone', 'timezoneid', 'localtimezone', 'systemtimezone', 'timezonename',
    'timezoneoffset', 'utcoffset', 'localtime', 'localtimestamp',
    'accesskeyid', 'secretaccesskey', 'sessiontoken', 'accesstoken',
    'refreshtoken', 'authorization', 'bearertoken', 'cookie', 'cookies',
    'setcookie', 'apikey', 'password', 'secret', 'privatekey', 'credential',
    'pathabsolute', 'filepath',
})

PRIVATE_KEY_RE = re.compile(
    r'^(?:dns|nameserver|networkadapter|networkinterface|'
    r'(?:local|remote|internal|external|private|public|client|server|peer)?'
    r'ip(?:v[46])?(?:addr(?:ess(?:es)?)?))$'
)

# Bounded hardware token regexes: separated into GPU vs CPU so `spoof` strategy replaces
# regional GPU SKUs (e.g. RTX 5090 D) with the configured persona GPU (e.g. RTX 5090).
_MODEL_TAIL = r'(?:\s+(?:(?:Ti|SUPER|XT|XTX|X3D|Pro|Max|Ultra|CPU|GPU|Edition|Series|Generation|Ada|Blackwell|Hopper|Ampere|Laptop|Mobile|Workstation|PCIe|NVL|SXM\d*|[DF]|DD)(?![A-Za-z])|[A-Za-z0-9._/-]*\d[A-Za-z0-9.+()/_-]*|@\s*\d+(?:\.\d+)?\s*[GM]Hz))*'
GPU_MODEL_RE = re.compile(
    r'(?i)\b(?:'
    r'(?:NVIDIA\s+)?(?:GeForce\s+)?(?:RTX|GTX|Tesla|Quadro)\s+[A-Z0-9][A-Z0-9._/-]*' + _MODEL_TAIL + r'|'
    r'NVIDIA\s+(?:[ABHVL]\d{2,3}[A-Z0-9-]*|TITAN)' + _MODEL_TAIL + r'|'
    r'(?:AMD\s+)?Radeon(?:\(TM\)|\(R\))?' + _MODEL_TAIL + r'|'
    r'Intel(?:\(R\))?\s+(?:Arc|Iris|UHD|HD)(?:\(TM\)|\(R\))?' + _MODEL_TAIL + r')'
)
CPU_MODEL_RE = re.compile(
    r'(?i)\b(?:'
    r'(?:AMD\s+)?(?:Ryzen|EPYC|Threadripper)(?:\(TM\)|\(R\))?' + _MODEL_TAIL + r'|'
    r'Intel(?:\(R\))?\s+(?:Core|Xeon|Celeron|Pentium)(?:\(TM\)|\(R\))?' + _MODEL_TAIL + r'|'
    r'Apple\s+M[1-9](?:\s+(?:Pro|Max|Ultra))?\b)'
)

HARDWARE_LABEL_RE = re.compile(
    r'(?im)^(\s*(?:graphics[ _-]*device[ _-]*(?:name|vendor(?:[ _-]*id)?|id|version|type)|'
    r'graphics[ _-]*(?:memory[ _-]*size|driver(?:[ _-]*version)?)|'
    r'gpu[ _-]*(?:name|model|vendor|memory|driver|uuid)|video[ _-]*(?:card|adapter|controller)|'
    r'cpu[ _-]*(?:name|model)|processor(?:[ _-]*name)?|device[ _-]*(?:name|model|id)|'
    r'host[ _-]*name|user[ _-]*name|logon[ _-]*server|registered[ _-]*owner|'
    r'machine[ _-]*(?:guid|id)|hwprofile[ _-]*guid|product[ _-]*id|'
    r'bios[ _-]*version|baseboard[ _-]*(?:product|serial)?|motherboard|'
    r'system[ _-]*(?:manufacturer|model)|os[ _-]*(?:name|version)|'
    r'volume[ _-]*serial[ _-]*number|physical[ _-]*address|driver[ _-]*version|pci[ _-]*bus(?:[ _-]*id)?|vbios|'
    r'DNS 服务器|主机名|设备名称|物理地址|卷的序列号)\s*[:=：]\s*)[^\r\n]*'
)

GPU_UUID_RE = re.compile(r'(?i)\b(?:MIG-)?GPU-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b')
WIN_SID_RE = re.compile(r'\bS-1-5-21-\d+-\d+-\d+(?:-\d+)?\b')
REG_PATH_RE = re.compile(r'(?i)\bHK(?:LM|CU|CR|U|CC|EY_[A-Z_]+)\\[^\s"\'<>|;]+')
PCI_PNP_RE = re.compile(r'(?i)(?:\bPCI\\)?VEN_[0-9A-F]{4}&DEV_[0-9A-F]{4}(?:&(?:SUBSYS|REV)_[0-9A-F]+)*(?:\\[^\s"\'<>|;,)]*)?')
PCI_BUS_RE = re.compile(r'(?i)\b(?:[0-9a-f]{4,8}:)[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]\b')
MAC_RE = re.compile(r'(?i)(?<![\w:])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![\w:])')
# Match file:///C:/... AND bare C:\foo\bar.py while stopping before whitespace, `:line`, `)`, `,`, quotes.
WIN_PATH_RE = re.compile(r'(?i)(?:file:/{2,3}|(?<![A-Za-z0-9_/]))[A-Z]:[\\/][^\s"\'<>|():,;]*')
UNC_PATH_RE = re.compile(r'\\\\[^\s\\/]+\\[^\s"\'<>|():,;]*')
POSIX_HOME_RE = re.compile(
    r'(?<![\w.])/(?:Users|home|root|private/var|Volumes|run/user|var/folders)(?:/[^\s"\'<>|():,;]*)?'
)
IPV4_RE = re.compile(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])')
IPV6_RE = re.compile(r'(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f:.]*(?:%[\w.-]+)?(?!\w)')
BEARER_RE = re.compile(r'(?i)\bBearer\s+[\w.+/=-]{8,}')
URL_CRED_RE = re.compile(r'(?i)(https?://)[^/\s:@]+(?::[^/\s@]+)?@')
QUERY_SECRET_RE = re.compile(
    r'(?i)([?&](?:token|access_token|api_key|secret|signature|password)=)[^&\s"\'<>]+'
)
AUTH_LINE_RE = re.compile(
    r'(?im)^(\s*(?:authorization|cookie|password|api[ _-]*key|access[ _-]*token)\s*[:=]\s*)[^\r\n]*'
)
EMAIL_LOCAL = r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]"
EMAIL_RE = re.compile(rf'(?<!{EMAIL_LOCAL}){EMAIL_LOCAL}+@[A-Z0-9-]+(?:\.[A-Z0-9-]+)+\b', re.I)
# Worldwide non-UTC timezone patterns (protects any user's local timezone, not only China).
LOCAL_ZONE_RE = re.compile(
    r'(?i)(?:Asia|America|Europe|Australia|Pacific|Africa|Indian|Atlantic)/[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)?|'
    r'(?:China|Tokyo|Korea|Taipei|Singapore|Pacific|Mountain|Central|Eastern|Greenwich|W\. Europe|Romance|'
    r'Central European|E\. Europe|AUS Eastern|India|Russian)\s+(?:Standard|Daylight)\s+Time|'
    r'中国标准时间|北京时间|\b(?:UTC|GMT)[+-](?:0?[1-9]|1[0-4])(?::?[0-5]\d)?\b'
)
# Supports both ISO "T" and space-separated timestamps, with optional space before offset (+08:00 / +0800).
ISO_TS_RE = re.compile(
    r'(?<!\w)\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:\s?(?:Z|[+-]\d\d:?\d\d))(?!\w)'
)
# Non-UTC numeric timezone offsets after RFC-2822/Git dates (e.g. `2026 +0800`, `1766677512 +0800`, `23:45:12 +0800`).
GIT_TZ_OFFSET_RE = re.compile(
    r'(?:(?<=\d\d:\d\d:\d\d\s)|(?<=\b(?:19|20)\d\d\s)|(?<=\b1[5-9]\d{8}\s))[+-](?:0[1-9]|1[0-4])[0-5]\d\b'
)
DNS_LINE_RE = re.compile(r'(?im)^[ \t]*(?:nameserver|search)[ \t]+[^\r\n]+')
TS_DOMAIN_RE = re.compile(r'(?i)\b[a-z0-9][a-z0-9.-]*\.ts\.net\b')
DATA_IMAGE_URI_RE = re.compile(r'data:image/(?:png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+', re.I)


def _to_utc_iso(match):
    raw = match.group(0)
    try:
        normalized = re.sub(r'\s+([+-]|Z)', r'\1', raw).replace(' ', 'T').replace('Z', '+00:00')
        if re.search(r'[+-]\d{4}$', normalized):
            normalized = normalized[:-2] + ':' + normalized[-2:]
        dt = datetime.datetime.fromisoformat(normalized).astimezone(datetime.timezone.utc)
        return dt.isoformat().replace('+00:00', 'Z')
    except ValueError:
        return raw


def _redact_ipv4(match):
    raw = match.group(0)
    try:
        ipaddress.IPv4Address(raw)
        return '[ip]'
    except ValueError:
        return raw


def _redact_ipv6(match):
    raw = match.group(0)
    candidate = raw.split('%', 1)[0].rstrip('.')
    try:
        ipaddress.IPv6Address(candidate)
        return '[ip]'
    except ValueError:
        return raw


def _replace_exact_set(text, items, replacement, *, word_boundary=False, ignore_case=True, hold=None):
    if not items or not text:
        return text
    flags = re.IGNORECASE if ignore_case else 0
    for val in sorted(items, key=len, reverse=True):
        if not val:
            continue
        if word_boundary:
            pat = r'(?<!\w)' + re.escape(val) + r'(?!\w)'
        else:
            pat = re.escape(val)
        if re.search(pat, text, flags):
            rep = hold(replacement) if hold else replacement
            text = re.sub(pat, lambda _m, _r=rep: _r, text, flags=flags)
    return text


def redact_text(text, *, profile=None):
    """Redact or spoof host identifiers, hardware fingerprints, paths, IPs, credentials, and TZ."""
    if not isinstance(text, str) or not text:
        return text
    prof = profile if profile is not None else get_active_device_profile()
    spoof = isinstance(prof, dict) and prof.get('strategy') == 'spoof'
    vault = get_host_vault()

    out = text
    saved_uris = []
    saved_reps = []

    def _hold_rep(value):
        token = f'\x00GPUMCP_REP_{len(saved_reps)}\x00'
        saved_reps.append((token, value))
        return token

    if 'data:image/' in out.lower():
        def _hold_uri(m):
            cleaned = _sanitize_data_uri(re.sub(r'\s+', '', m.group(0)))
            token = f'\x00GPUMCP_URI_{len(saved_uris)}\x00'
            saved_uris.append((token, cleaned))
            return token
        out = DATA_IMAGE_URI_RE.sub(_hold_uri, out)

    rep_gpu = prof['gpu_name'] if spoof else '[hardware]'
    rep_cpu = prof['cpu_name'] if spoof else '[hardware]'
    rep_gpu_uuid = prof['gpu_uuid'] if spoof else '[gpu-uuid]'
    rep_pci = prof['pci_bus_id'] if spoof else '[pci-bus]'
    rep_vram = f"{prof['gpu_vram_mb']} MiB" if spoof else '[vram]'
    rep_mid = prof['machine_id'] if spoof else '[machine-id]'
    rep_mac = prof['mac_address'] if spoof else '[mac]'
    rep_host = prof['hostname'] if spoof else '[host-user]'
    rep_user = prof['username'] if spoof else '[host-user]'
    rep_tz = prof['timezone'] if spoof else 'UTC'
    rep_loc = prof['locale'] if spoof else 'en_US.UTF-8'

    # 1. Exact real-host Fingerprint Vault scrubbing (longest-first, including encoded forms).
    for hp in sorted(vault.host_paths, key=len, reverse=True):
        pat = re.escape(hp) + r'[^\s"\'<>|():,;]*'
        if re.search(pat, out, re.IGNORECASE):
            out = re.sub(pat, '[local-path]', out, flags=re.IGNORECASE)
    out = _replace_exact_set(out, vault.encoded_secrets, '[redacted-fingerprint]', word_boundary=False, ignore_case=False)
    out = _replace_exact_set(out, vault.gpu_uuids, rep_gpu_uuid, word_boundary=False, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.gpu_serials, '[redacted]', word_boundary=False, ignore_case=True)
    out = _replace_exact_set(out, vault.gpu_names, rep_gpu, word_boundary=True, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.cpu_names, rep_cpu, word_boundary=True, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.pci_bus_ids, rep_pci, word_boundary=False, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.vram_labels, rep_vram, word_boundary=False, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.machine_ids, rep_mid, word_boundary=False, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.hardware_ids, '[redacted]', word_boundary=False, ignore_case=True)
    out = _replace_exact_set(out, vault.sids, '[windows-sid]', word_boundary=False, ignore_case=True)
    out = _replace_exact_set(out, vault.macs, rep_mac, word_boundary=False, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.tz_names, rep_tz, word_boundary=False, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.locale_names, rep_loc, word_boundary=False, ignore_case=True, hold=_hold_rep if spoof else None)

    # 2. Generic structural & hardware pattern scrubbing.
    out = DNS_LINE_RE.sub('[dns]', out)
    out = AUTH_LINE_RE.sub(r'\1[redacted]', out)

    def _label_sub(m):
        prefix = m.group(1)
        low = prefix.lower()
        if spoof:
            if any(k in low for k in ('gpu', 'graphics', 'video', 'adapter')):
                if 'uuid' in low:
                    return prefix + _hold_rep(rep_gpu_uuid)
                if 'driver' in low:
                    return prefix + _hold_rep(prof['gpu_driver'])
                if 'memory' in low:
                    return prefix + _hold_rep(rep_vram)
                return prefix + _hold_rep(rep_gpu)
            if 'cpu' in low or 'processor' in low:
                return prefix + _hold_rep(rep_cpu)
            if 'host' in low or '主机名' in low or '设备名称' in low:
                return prefix + _hold_rep(rep_host)
            if 'user' in low:
                return prefix + _hold_rep(rep_user)
            if 'machine' in low:
                return prefix + _hold_rep(rep_mid)
            if 'physical' in low or '物理地址' in low:
                return prefix + _hold_rep(rep_mac)
            if 'pci' in low:
                return prefix + _hold_rep(rep_pci)
        return prefix + '[hardware]'

    out = HARDWARE_LABEL_RE.sub(_label_sub, out)
    out = GPU_UUID_RE.sub(lambda _m: _hold_rep(rep_gpu_uuid) if spoof else '[gpu-uuid]', out)
    out = WIN_SID_RE.sub('[windows-sid]', out)
    out = REG_PATH_RE.sub('[registry-path]', out)
    out = PCI_PNP_RE.sub('[pci-device]', out)
    out = GPU_MODEL_RE.sub(lambda _m: _hold_rep(rep_gpu) if spoof else '[hardware]', out)
    out = CPU_MODEL_RE.sub(lambda _m: _hold_rep(rep_cpu) if spoof else '[hardware]', out)
    out = PCI_BUS_RE.sub(lambda _m: _hold_rep(rep_pci) if spoof else '[pci-bus]', out)
    out = BEARER_RE.sub('[credential]', out)
    out = URL_CRED_RE.sub(r'\1[credential]@', out)
    out = QUERY_SECRET_RE.sub(r'\1[redacted]', out)
    out = MAC_RE.sub(lambda _m: _hold_rep(rep_mac) if spoof else '[mac]', out)
    out = UNC_PATH_RE.sub('[local-path]', out)
    out = WIN_PATH_RE.sub('[local-path]', out)
    out = POSIX_HOME_RE.sub('[local-path]', out)
    out = TS_DOMAIN_RE.sub('[tailnet-host]', out)
    if '@' in out:
        out = EMAIL_RE.sub('[email]', out)
    out = ISO_TS_RE.sub(_to_utc_iso, out)
    out = GIT_TZ_OFFSET_RE.sub('+0000', out)
    out = LOCAL_ZONE_RE.sub(lambda _m: _hold_rep(rep_tz) if spoof else 'UTC', out)
    out = IPV6_RE.sub(_redact_ipv6, out)
    out = IPV4_RE.sub(_redact_ipv4, out)

    # 3. Hostnames & usernames after path/email/IP patterns.
    out = _replace_exact_set(out, vault.hostnames, rep_host, word_boundary=True, ignore_case=True, hold=_hold_rep if spoof else None)
    out = _replace_exact_set(out, vault.usernames, rep_user, word_boundary=True, ignore_case=True, hold=_hold_rep if spoof else None)

    for token, val in saved_reps:
        out = out.replace(token, val)
    for token, cleaned in saved_uris:
        out = out.replace(token, cleaned)
    return out


def _sanitize_data_uri(value):
    low = value[:64].lower()
    if low.startswith('data:image/png;base64,'):
        prefix, b64 = value.split(',', 1)
        try:
            return prefix + ',' + strip_png_base64(b64, max_bytes=16 * 1024 * 1024)
        except ValueError:
            return '[invalid-png-omitted]'
    if low.startswith(('data:image/jpeg;base64,', 'data:image/jpg;base64,')):
        prefix, b64 = value.split(',', 1)
        try:
            cleaned = strip_jpeg_metadata(base64.b64decode(b64, validate=True))
            return prefix + ',' + base64.b64encode(cleaned).decode('ascii')
        except ValueError:
            return '[invalid-jpeg-omitted]'
    if low.startswith('data:image/webp;base64,'):
        prefix, b64 = value.split(',', 1)
        try:
            cleaned = strip_webp_metadata(base64.b64decode(b64, validate=True))
            return prefix + ',' + base64.b64encode(cleaned).decode('ascii')
        except ValueError:
            return '[invalid-webp-omitted]'
    return value


def redact_json(value, *, max_depth=16, profile=None):
    """Recursively sanitize structured JSON crossing the remote boundary."""
    if max_depth <= 0:
        return '[depth-limit]'
    if isinstance(value, dict):
        # Preserve raw Base64 MCP image blocks: strip binary metadata rather than running text regexes!
        if value.get('type') == 'image' and isinstance(value.get('data'), str):
            mime = str(value.get('mimeType') or value.get('mime_type') or '').lower()
            raw_b64 = value['data']
            if mime == 'image/png':
                try:
                    clean_b64 = strip_png_base64(raw_b64, max_bytes=16 * 1024 * 1024)
                except ValueError:
                    clean_b64 = ''
            elif mime in ('image/jpeg', 'image/jpg'):
                try:
                    clean_b64 = base64.b64encode(strip_jpeg_metadata(base64.b64decode(raw_b64, validate=True))).decode('ascii')
                except ValueError:
                    clean_b64 = ''
            elif mime == 'image/webp':
                try:
                    clean_b64 = base64.b64encode(strip_webp_metadata(base64.b64decode(raw_b64, validate=True))).decode('ascii')
                except ValueError:
                    clean_b64 = ''
            else:
                clean_b64 = raw_b64
            result = {}
            for k, v in value.items():
                if k == 'data':
                    result['data'] = clean_b64
                    continue
                key = str(k)
                norm = re.sub(r'[^a-z0-9]', '', key.lower())
                if norm in PRIVATE_KEYS or PRIVATE_KEY_RE.match(norm):
                    continue
                result[redact_text(key, profile=profile)] = redact_json(v, max_depth=max_depth - 1, profile=profile)
            return result
        result = {}
        for k, v in value.items():
            key = str(k)
            norm = re.sub(r'[^a-z0-9]', '', key.lower())
            if norm in PRIVATE_KEYS or PRIVATE_KEY_RE.match(norm):
                continue
            clean_key = redact_text(key, profile=profile)
            result[clean_key] = redact_json(v, max_depth=max_depth - 1, profile=profile)
        return result
    if isinstance(value, list):
        return [redact_json(item, max_depth=max_depth - 1, profile=profile) for item in value]
    if isinstance(value, str):
        if value.startswith(('data:image/', 'data:audio/', 'data:application/')):
            return _sanitize_data_uri(value)
        return redact_text(value, profile=profile)
    return value


# Safe PNG chunks: pixels + non-PII fixed-size color-space chunks (sRGB=1B, gAMA=4B, cHRM=32B).
_SAFE_PNG_CHUNKS = frozenset({b'IHDR', b'PLTE', b'IDAT', b'tRNS', b'IEND', b'sRGB', b'gAMA', b'cHRM'})
_FIXED_COLOR_SIZES = {b'sRGB': 1, b'gAMA': 4, b'cHRM': 32}


def strip_png_metadata(raw_bytes, *, max_bytes=128 * 1024 * 1024, max_dim=16384):
    """Strip EXIF, tEXt, zTXt, iTXt, tIME, pHYs, iCCP while preserving pixels & safe color chunks."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise ValueError('PNG payload must be bytes.')
    data = bytes(raw_bytes)
    if len(data) > max_bytes or data[:8] != b'\x89PNG\r\n\x1a\n':
        raise ValueError('Invalid PNG image data.')
    out = bytearray(data[:8])
    pos = 8
    has_ihdr = False
    while pos + 12 <= len(data):
        size = struct.unpack('>I', data[pos:pos + 4])[0]
        end = pos + size + 12
        if end > len(data):
            raise ValueError('Truncated PNG chunk.')
        kind = data[pos + 4:pos + 8]
        payload = data[pos + 8:pos + 8 + size]
        expected_crc = struct.unpack('>I', data[end - 4:end])[0]
        if (zlib.crc32(kind + payload) & 0xFFFFFFFF) != expected_crc:
            raise ValueError('Corrupt PNG chunk CRC.')
        if kind == b'IHDR':
            if size != 13:
                raise ValueError('Invalid PNG IHDR chunk.')
            width, height = struct.unpack('>II', payload[:8])
            if not (1 <= width <= max_dim and 1 <= height <= max_dim):
                raise ValueError('PNG dimensions exceed limit.')
            has_ihdr = True
        if kind in _SAFE_PNG_CHUNKS:
            if kind in _FIXED_COLOR_SIZES and size != _FIXED_COLOR_SIZES[kind]:
                pass  # Drop malformed color chunk
            else:
                out.extend(data[pos:end])
        pos = end
        if kind == b'IEND' and has_ihdr:
            return bytes(out)
    raise ValueError('Incomplete PNG image.')


def strip_png_base64(encoded, *, max_bytes=12 * 1024 * 1024, max_dim=8192):
    raw = base64.b64decode(encoded, validate=True)
    cleaned = strip_png_metadata(raw, max_bytes=max_bytes, max_dim=max_dim)
    return base64.b64encode(cleaned).decode('ascii')


def strip_jpeg_metadata(raw_bytes, *, max_bytes=128 * 1024 * 1024):
    """Strip EXIF/XMP/IPTC/Comment (APP1..APP15, COM) segments from JPEG while keeping JFIF & image scan."""
    data = bytes(raw_bytes)
    if len(data) > max_bytes or not data.startswith(b'\xff\xd8'):
        raise ValueError('Invalid JPEG image data.')
    out = bytearray(b'\xff\xd8')
    pos = 2
    n = len(data)
    while pos < n:
        if data[pos] != 0xFF:
            raise ValueError('Malformed JPEG marker stream.')
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            out.extend(b'\xff\xd9')
            return bytes(out)
        if marker == 0xDA:  # SOS -> copy rest of entropy-coded scan through EOI
            out.extend(b'\xff\xda')
            out.extend(data[pos:])
            return bytes(out)
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            out.extend(bytes((0xFF, marker)))
            continue
        if pos + 2 > n:
            raise ValueError('Truncated JPEG segment.')
        seg_len = struct.unpack('>H', data[pos:pos + 2])[0]
        if seg_len < 2 or pos + seg_len > n:
            raise ValueError('Invalid JPEG segment length.')
        # Strip APP1..APP15 (0xE1..0xEF: EXIF, XMP, ICC, Photoshop) and COM (0xFE)
        if not (0xE1 <= marker <= 0xEF or marker == 0xFE):
            out.extend(bytes((0xFF, marker)))
            out.extend(data[pos:pos + seg_len])
        pos += seg_len
    return bytes(out)


def strip_webp_metadata(raw_bytes, *, max_bytes=128 * 1024 * 1024):
    """Strip EXIF, XMP, and ICCP RIFF chunks from WebP images (updating VP8X flags if present)."""
    data = bytes(raw_bytes)
    if len(data) > max_bytes or len(data) < 12 or data[:4] != b'RIFF' or data[8:12] != b'WEBP':
        raise ValueError('Invalid WebP image data.')
    chunks = bytearray()
    pos = 12
    n = len(data)
    while pos + 8 <= n:
        fourcc = data[pos:pos + 4]
        csize = struct.unpack('<I', data[pos + 4:pos + 8])[0]
        padded = csize + (csize & 1)
        end = pos + 8 + padded
        if end > n:
            raise ValueError('Truncated WebP RIFF chunk.')
        if fourcc not in (b'EXIF', b'XMP ', b'ICCP'):
            payload = bytearray(data[pos + 8:pos + 8 + csize])
            if fourcc == b'VP8X' and len(payload) >= 1:
                # Clear ICCP (bit 5), EXIF (bit 3), XMP (bit 2) flags
                payload[0] &= ~(0x20 | 0x08 | 0x04)
            chunks.extend(fourcc)
            chunks.extend(struct.pack('<I', len(payload)))
            chunks.extend(payload)
            if len(payload) & 1:
                chunks.append(0)
        pos = end
    return b'RIFF' + struct.pack('<I', 4 + len(chunks)) + b'WEBP' + bytes(chunks)


_GLB_META_KEYS = frozenset({
    'extras', 'generator', 'copyright', 'comment', 'description', 'filepath', 'path', 'uri',
    'meta', 'author', 'authors', 'contactinformation', 'copyrightinformation',
    'reference', 'references', 'exporterversion',
})


def _clean_glb_json(node, *, inside_meta=False, depth=0):
    if depth > 24:
        return node
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            low = str(k).lower()
            is_meta = inside_meta or low in _GLB_META_KEYS
            if low == 'uri' and isinstance(v, str):
                if v.lower().startswith('data:image/'):
                    out[k] = _sanitize_data_uri(v)
                else:
                    out[k] = redact_text(v)
            elif low == 'extras' and isinstance(v, dict):
                out[k] = redact_json(v)
            else:
                out[k] = _clean_glb_json(v, inside_meta=is_meta, depth=depth + 1)
        return out
    if isinstance(node, list):
        return [_clean_glb_json(item, inside_meta=inside_meta, depth=depth + 1) for item in node]
    if isinstance(node, str) and inside_meta:
        return redact_text(node)
    return node


def strip_glb_metadata(raw_bytes, *, max_bytes=256 * 1024 * 1024):
    """Sanitize host paths & metadata strings inside GLB/VRM 2.0 JSON chunk while preserving binary data."""
    data = bytes(raw_bytes)
    if len(data) < 20 or len(data) > max_bytes:
        return data
    magic, version, total, chunk_len, chunk_type = struct.unpack('<4sIIII', data[:20])
    if magic != b'glTF' or version != 2 or total != len(data) or chunk_type != 0x4E4F534A or chunk_len == 0 or 20 + chunk_len > total:
        return data
    try:
        doc = json.loads(data[20:20 + chunk_len].decode('utf-8'))
    except (UnicodeError, ValueError):
        return data
    cleaned_doc = _clean_glb_json(doc)
    encoded = json.dumps(cleaned_doc, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    encoded += b' ' * (-len(encoded) % 4)
    tail = data[20 + chunk_len:]
    new_total = 20 + len(encoded) + len(tail)
    if new_total > 0xFFFFFFFF:
        return data
    return struct.pack('<4sIIII', b'glTF', 2, new_total, len(encoded), chunk_type) + encoded + tail


def strip_image_metadata(raw_bytes, suffix, *, max_bytes=128 * 1024 * 1024):
    suf = (suffix or '').lower()
    if suf == '.png':
        return strip_png_metadata(raw_bytes, max_bytes=max_bytes)
    if suf in ('.jpg', '.jpeg'):
        return strip_jpeg_metadata(raw_bytes, max_bytes=max_bytes)
    if suf == '.webp':
        return strip_webp_metadata(raw_bytes, max_bytes=max_bytes)
    if suf in ('.glb', '.vrm'):
        return strip_glb_metadata(raw_bytes, max_bytes=max(max_bytes, 256 * 1024 * 1024))
    return bytes(raw_bytes)
