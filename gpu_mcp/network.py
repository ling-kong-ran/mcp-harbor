"""Multi-peer private network authorization with TTL-cached Tailscale verification.

Supports both:
- Tailscale peers (100.64.0.0/10), verified against `tailscale status --json` with a 60s TTL cache.
- Private WireGuard / Host-Only peers (RFC 1918 private subnet),
  verified by exact bound interface + peer IP + constant-time Bearer token.
"""
import hmac
import ipaddress
import json
import os
import pathlib
import shutil
import subprocess
import threading
import time

TAILSCALE_NET = ipaddress.IPv4Network('100.64.0.0/10')


_PROBE_TIMEOUT = object()


class TailscaleCache:
    """Caches `tailscale status --json` to avoid spawning a subprocess per HTTP call.

    Tolerates transient subprocess timeouts under 100% host CPU load for a bounded
    grace window while remaining strictly fail-closed on any real Tailscale outage,
    stopped backend, or peer removal.
    """

    def __init__(self, ttl_seconds=60.0, stale_grace_seconds=180.0):
        self.ttl = float(ttl_seconds)
        self.stale_grace = float(stale_grace_seconds)
        self._lock = threading.Lock()
        self._expires_at = 0.0
        self._verified_at = 0.0
        self._last_probe_at = 0.0
        self._own = None
        self._peers = frozenset()

    def _find_cli(self):
        exe = shutil.which('tailscale')
        if exe:
            return exe
        candidates = (
            pathlib.Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / 'Tailscale/tailscale.exe',
            pathlib.Path('/Applications/Tailscale.app/Contents/MacOS/Tailscale'),
        )
        return next((str(p) for p in candidates if p.is_file()), None)

    def _probe(self):
        exe = self._find_cli()
        if not exe:
            return None, frozenset()
        flags = 0x08000000 if os.name == 'nt' else 0
        try:
            proc = subprocess.run([exe, 'status', '--json'], capture_output=True, timeout=15, creationflags=flags)
            if proc.returncode != 0:
                return None, frozenset()
            data = json.loads(proc.stdout)
            if data.get('BackendState') != 'Running':
                return None, frozenset()
            own_ips = [
                ip for ip in data.get('Self', {}).get('TailscaleIPs', [])
                if ':' not in ip and ipaddress.IPv4Address(ip) in TAILSCALE_NET
            ]
            if len(own_ips) != 1:
                return None, frozenset()
            peer_ips = set()
            for node in (data.get('Peer') or {}).values():
                for ip in node.get('TailscaleIPs', []):
                    if ':' not in ip and ipaddress.IPv4Address(ip) in TAILSCALE_NET:
                        peer_ips.add(ip)
            return own_ips[0], frozenset(peer_ips)
        except subprocess.TimeoutExpired:
            return _PROBE_TIMEOUT, frozenset()
        except Exception:
            return None, frozenset()

    def status(self, force=False):
        with self._lock:
            now = time.monotonic()
            if not force and now < self._expires_at:
                return self._own, self._peers
            own, peers = self._probe()
            now_after = time.monotonic()
            self._last_probe_at = now_after
            if own is _PROBE_TIMEOUT:
                if self._own is not None and self._verified_at > 0.0 and (now_after - self._verified_at) <= self.stale_grace:
                    self._expires_at = now_after + 10.0
                    return self._own, self._peers
                self._own = None
                self._peers = frozenset()
                self._verified_at = 0.0
                self._expires_at = now_after + 5.0
                return None, frozenset()
            self._own = own
            self._peers = peers
            if own:
                self._verified_at = now_after
                self._expires_at = now_after + self.ttl
            else:
                self._verified_at = 0.0
                self._expires_at = now_after + 5.0
            return own, peers

    def accepts(self, local_ip, peer_ip):
        try:
            if ipaddress.IPv4Address(local_ip) not in TAILSCALE_NET:
                return False
            if ipaddress.IPv4Address(peer_ip) not in TAILSCALE_NET:
                return False
        except ValueError:
            return False
        own, peers = self.status()
        if own == local_ip and peer_ip != own and peer_ip in peers:
            return True
        # Re-probe once on miss in case a peer just came online (debounced to avoid timeout storms).
        with self._lock:
            if (time.monotonic() - self._last_probe_at) < 3.0:
                return False
        own, peers = self.status(force=True)
        return own == local_ip and peer_ip != own and peer_ip in peers


class PeerAuthenticator:
    """Authenticates incoming HTTP requests against configured private/Tailscale peers."""

    def __init__(self, config_store, ts_cache=None):
        self.config_store = config_store
        self.ts_cache = ts_cache or TailscaleCache()

    def authenticate(self, local_ip, remote_ip, headers):
        """Return matching Peer dict if authorized, else None."""
        # Reject browser cross-origin requests (DNS rebinding / CSRF protection).
        if 'Origin' in headers:
            return None
        auth_headers = headers.get_all('Authorization', []) if hasattr(headers, 'get_all') else [headers.get('Authorization', '')]
        if len(auth_headers) != 1:
            return None
        presented = auth_headers[0]
        if not isinstance(presented, str) or not presented.startswith('Bearer '):
            return None

        with self.config_store.lock:
            peers = list(self.config_store.data.get('peers') or [])

        for peer in peers:
            if not peer.get('enabled', True):
                continue
            if peer.get('peer_ip') != remote_ip:
                continue
            if peer.get('listen_ip') and peer.get('listen_ip') != local_ip:
                continue
            expected = 'Bearer ' + peer.get('token', '')
            if not hmac.compare_digest(presented.encode('utf-8'), expected.encode('utf-8')):
                continue
            if peer.get('network_type') == 'tailscale':
                if not self.ts_cache.accepts(local_ip, remote_ip):
                    return None
            else:
                # Private WireGuard / Host-Only link: strictly RFC1918 or loopback (never 100.64/10).
                try:
                    l_addr = ipaddress.IPv4Address(local_ip)
                    r_addr = ipaddress.IPv4Address(remote_ip)
                    if l_addr in TAILSCALE_NET or r_addr in TAILSCALE_NET:
                        return None
                    if not ((l_addr.is_private or l_addr.is_loopback) and (r_addr.is_private or r_addr.is_loopback)):
                        return None
                except ValueError:
                    return None
            return dict(peer)
        return None
