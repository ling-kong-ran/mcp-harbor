"""Peer-isolated, auto-provisioned server workspaces (zero pre-existing host projects required).

Every workspace lives strictly inside `<data_dir>/workspaces/<peer_id>/<workspace_id>/`:
- Auto-created on first sync, file write, or engine call.
- Completely isolated from the host's real filesystem and from other peers.
- Engine subdirectories (.uproject, project.godot, Unity Assets/Packages/ProjectSettings)
  are discovered dynamically inside the workspace without host-side pre-configuration.
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import uuid
import zipfile

from gpu_mcp.config import SLUG_RE
from gpu_mcp.fingerprint import get_active_device_profile
from gpu_mcp.privacy import redact_json, redact_text, strip_image_metadata
from gpu_mcp.sandbox import cleanup_workspace_sandbox

WORKSPACE_ID_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
SHA256_RE = re.compile(r'^[a-fA-F0-9]{64}$')
GIT_REMOTE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
GIT_BRANCH_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$')
RESERVED_WIN_RE = re.compile(r'^(con|nul|prn|aux|com[1-9]|lpt[1-9])(\.|$)', re.I)
MAX_ARCHIVE_ENTRY_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 32 * 1024 ** 3

# Protected engine/build caches never exposed or wiped during incremental sync.
DENY_PARTS = frozenset({
    '.git', '.svn', '.godot', 'node_modules', '__pycache__', '.venv', 'venv',
    '.ssh', '.aws', '.kube', '.gnupg', '.codex', '.claude', '.agent_bridge',
    'library', 'temp', 'logs', 'usersettings',
    'intermediate', 'saved', 'binaries', 'deriveddatacache',
})
DENY_SUFFIX = frozenset({
    '.exe', '.dll', '.pyd', '.so', '.dylib', '.drv', '.sys', '.ocx', '.cpl', '.msi',
    '.bat', '.cmd', '.vbs', '.com', '.scr',
    '.lnk', '.pem', '.key', '.pfx', '.p12', '.log',
})
DENY_NAMES = frozenset({
    'credentials.json', 'secrets.json',
    'id_rsa', 'id_ed25519', 'id_ecdsa',
    '.netrc', '.npmrc', '.pypirc', '.git-credentials', '.last-used',
})
TEXT_SUFFIXES = frozenset({
    '.json', '.txt', '.md', '.csv', '.yaml', '.yml', '.toml', '.ini', '.cfg',
    '.gd', '.py', '.sh', '.ps1', '.cs', '.cpp', '.h', '.hpp', '.hlsl', '.glsl', '.gdshader',
    '.shader', '.gltf', '.obj', '.mtl', '.usda', '.xml', '.import', '.meta',
    '.uxml', '.uss', '.godot', '.tscn', '.tres', '.uproject', '.uplugin',
    '.html', '.js', '.ts', '.css', '.svg',
})
STRIP_MEDIA_SUFFIXES = frozenset({'.png', '.jpg', '.jpeg', '.webp', '.glb', '.vrm'})


def sha256_file(path):
    path = pathlib.Path(path)
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def clean_workspace_id(value):
    wid = str(value or 'default').strip().lower()
    if not WORKSPACE_ID_RE.fullmatch(wid) or '..' in wid or wid.endswith('.'):
        raise ValueError('workspace_id must be 1..64 lowercase chars [a-z0-9._-].')
    return wid


def clean_relative(value):
    """Validate and normalize a workspace-relative POSIX path."""
    if (not isinstance(value, str) or not value or len(value) > 500
            or '\\' in value or ':' in value or value.startswith('/') or '\x00' in value):
        raise ValueError('Path must be a clean workspace-relative POSIX path.')
    parts = value.split('/')
    for part in parts:
        low = part.lower()
        if (part in ('', '.', '..') or part.endswith(('.', ' '))
                or low in DENY_PARTS or low in DENY_NAMES
                or low.startswith('.env') or RESERVED_WIN_RE.match(part)):
            raise ValueError(f'Workspace path segment is not exposed: {part}')
    if pathlib.PurePosixPath(value).suffix.lower() in DENY_SUFFIX or '.so.' in pathlib.PurePosixPath(value).name.lower():
        raise ValueError('Executable, native library, system, or credential files are not exposed.')
    return value


def safe_inside(root, relative, *, allow_internal=False):
    """Resolve a path strictly inside `root`, rejecting symlinks and Windows reparse points."""
    root = pathlib.Path(root).resolve()
    if not allow_internal:
        clean_relative(relative)
    else:
        if (not isinstance(relative, str) or not relative or '\\' in relative
                or ':' in relative or relative.startswith('/') or '\x00' in relative
                or any(p in ('', '.', '..') for p in relative.split('/'))):
            raise ValueError('Invalid internal relative path.')
    target = root.joinpath(*relative.split('/'))
    for part in (target, *target.parents):
        if part == root:
            break
        if part.exists():
            st = part.lstat()
            if part.is_symlink() or (getattr(st, 'st_file_attributes', 0) & 0x400):
                raise ValueError('Symlinks and reparse points are not allowed.')
    resolved = target.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError('Path escapes the workspace directory.')
    return target


def find_engine_subdir(root, engine, explicit_subdir=None):
    """Dynamically locate an engine's project folder inside an ephemeral workspace."""
    root = pathlib.Path(root).resolve()
    if explicit_subdir is not None:
        cleaned = str(explicit_subdir).strip().strip('/')
        if cleaned in ('', '.'):
            return root, ''
        target = safe_inside(root, cleaned)
        return target, cleaned

    def matches(folder, dirs, files):
        if engine == 'unreal':
            return any(f.lower().endswith('.uproject') for f in files)
        if engine == 'godot':
            return 'project.godot' in files
        if engine == 'unity':
            return 'Assets' in dirs and 'Packages' in dirs and 'ProjectSettings' in dirs
        return False

    base_depth = len(root.parts)
    hits = []
    for cur_str, dirs, files in os.walk(root, followlinks=False):
        cur = pathlib.Path(cur_str)
        depth = len(cur.parts) - base_depth
        dirs[:] = [
            d for d in sorted(dirs)
            if d.lower() not in DENY_PARTS and not d.startswith('.')
        ] if depth < 2 else []
        if matches(cur, dirs, files):
            rel = '' if cur == root else cur.relative_to(root).as_posix()
            hits.append((cur, rel))
            if depth == 0:
                return cur, rel
    if len(hits) == 1:
        return hits[0]
    return root, ''


class WorkspaceManager:
    """Manages peer-namespaced ephemeral workspaces owned entirely by the GPU MCP server."""

    def __init__(self, config_store, scheduler):
        self.config_store = config_store
        self.scheduler = scheduler
        self.base_dir = self.config_store.data_dir / 'workspaces'
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.filtered_dir = self.config_store.data_dir / 'filtered-downloads'
        self.filtered_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _validate_ns(ns):
        val = str(ns or '').strip().lower()
        if not val or not SLUG_RE.fullmatch(val):
            raise ValueError('Invalid peer namespace id.')
        return val

    @classmethod
    def _peer_ns(cls, peer):
        if isinstance(peer, dict) and peer.get('id'):
            return cls._validate_ns(peer['id'])
        return 'local'

    def _safe_workspace_root(self, ns, wid):
        ns = self._validate_ns(ns)
        wid = clean_workspace_id(wid)
        base = self.base_dir.resolve()
        ns_dir = (base / ns).resolve()
        if ns_dir.parent != base:
            raise ValueError('Invalid peer namespace path.')
        root = (ns_dir / wid).resolve()
        if root.parent != ns_dir:
            raise ValueError('Invalid workspace path.')
        return ns, wid, root

    def _cleanup_engine_state(self, root):
        resolved = pathlib.Path(root).resolve()
        key = hashlib.sha256(str(resolved).encode()).hexdigest()[:16]
        for sub in ('unreal', 'unity', 'blender-spool', 'vroid-sessions'):
            target = self.config_store.data_dir / sub / key
            if target.is_dir():
                shutil.rmtree(target, ignore_errors=True)
        cleanup_workspace_sandbox(resolved)

    def _find_approved_dir(self, wid):
        with self.config_store.lock:
            for d in self.config_store.data.get('allowed_dirs') or []:
                if isinstance(d, dict) and d.get('enabled', True) and d.get('id') == wid:
                    return dict(d)
        return None

    @staticmethod
    def _touch(root):
        marker = pathlib.Path(root) / '.last-used'
        try:
            if time.time() - marker.stat().st_mtime < 60:
                return
        except FileNotFoundError:
            pass
        marker.touch()

    def ensure(self, workspace_id='default', *, peer=None, touch=True):
        """Resolve an admin-approved directory or auto-create a peer-isolated ephemeral workspace."""
        wid = clean_workspace_id(workspace_id)
        ns = self._peer_ns(peer)
        approved = self._find_approved_dir(wid)
        if approved is not None:
            if peer is not None and ns not in (approved.get('allowed_peers') or []):
                raise ValueError(f'Workspace "{wid}" is not authorized for this peer.')
            p = pathlib.Path(approved['path'])
            if not p.is_dir() or p.is_symlink() or (getattr(p.lstat(), 'st_file_attributes', 0) & 0x400):
                raise ValueError(f'Approved directory "{wid}" is unavailable on host.')
            root = p.resolve()
            peer_has_sandbox = True if peer is None else ('sandbox' in (peer.get('allowed_modules') or []))
            read_only = bool(approved.get('read_only', False))
            meta = {
                'id': wid,
                'peer_id': ns,
                'root': str(root),
                'approved_dir': True,
                'read_only': read_only,
                # On admin-approved host directories, only kernel-sandboxed scripts are allowed (when
                # peer has `sandbox` enabled and the directory permits scripts), never unsandboxed
                # host-user Godot/Unreal/Blender scripts.
                'allow_scripts': False,
                'allow_sandbox_scripts': bool(peer_has_sandbox and approved.get('allow_scripts', True)),
                'allow_git_pull': False if read_only else bool(approved.get('allow_git_pull', True)),
            }
            return meta, root

        ns, wid, root = self._safe_workspace_root(ns, wid)
        root.mkdir(parents=True, exist_ok=True)
        if touch:
            self._touch(root)

        peer_has_sandbox = True if peer is None else ('sandbox' in (peer.get('allowed_modules') or []))
        peer_engine_scripts = bool((peer or {}).get('allow_scripts', True if peer is None else False))
        meta = {
            'id': wid,
            'peer_id': ns,
            'root': str(root),
            'approved_dir': False,
            'read_only': False,
            'allow_scripts': peer_engine_scripts,
            'allow_sandbox_scripts': peer_has_sandbox,
        }
        return meta, root

    # Alias for callers expecting resolve()
    def resolve(self, workspace_id='default', *, peer=None, touch=True):
        return self.ensure(workspace_id, peer=peer, touch=touch)

    def _dir_stats(self, root):
        total_bytes = 0
        file_count = 0
        for cur, dirs, files in os.walk(root, followlinks=False):
            for name in files:
                if name == '.last-used':
                    continue
                fp = pathlib.Path(cur) / name
                try:
                    total_bytes += fp.stat().st_size
                    file_count += 1
                except OSError:
                    pass
        marker = root / '.last-used'
        try:
            last_used = marker.stat().st_mtime
        except OSError:
            last_used = root.stat().st_mtime
        return file_count, total_bytes, last_used

    def list_workspaces(self, *, peer=None, include_all_peers=False):
        rows = []
        if include_all_peers:
            ns_dirs = sorted(p for p in self.base_dir.iterdir() if p.is_dir()) if self.base_dir.is_dir() else []
        else:
            ns_dir = self.base_dir / self._peer_ns(peer)
            ns_dirs = [ns_dir] if ns_dir.is_dir() else []
        for nd in ns_dirs:
            for wd in sorted(p for p in nd.iterdir() if p.is_dir()):
                if not WORKSPACE_ID_RE.fullmatch(wd.name):
                    continue
                fc, tb, lu = self._dir_stats(wd)
                row = {
                    'workspace_id': wd.name,
                    'kind': 'ephemeral',
                    'read_only': False,
                    'files': fc,
                    'bytes': tb,
                    'last_used': round(lu, 2),
                }
                if include_all_peers:
                    row['peer_id'] = nd.name
                rows.append(row)

        if not include_all_peers:
            ns = self._peer_ns(peer)
            with self.config_store.lock:
                approved_list = list(self.config_store.data.get('allowed_dirs') or [])
            for d in approved_list:
                if not isinstance(d, dict) or not d.get('enabled', True):
                    continue
                if peer is not None and ns not in (d.get('allowed_peers') or []):
                    continue
                p = pathlib.Path(d.get('path', ''))
                if not p.is_dir() or p.is_symlink():
                    continue
                peer_has_sandbox = True if peer is None else ('sandbox' in (peer.get('allowed_modules') or []))
                ro = bool(d.get('read_only', False))
                rows.append({
                    'workspace_id': d['id'],
                    'kind': 'approved_dir',
                    'read_only': ro,
                    'allow_scripts': bool(peer_has_sandbox and d.get('allow_scripts', True)),
                    'allow_git_pull': False if ro else bool(d.get('allow_git_pull', True)),
                })
        return rows

    def delete_workspace(self, workspace_id, *, peer=None, peer_id_override=None):
        wid = clean_workspace_id(workspace_id)
        if self._find_approved_dir(wid) is not None:
            raise ValueError('Server-approved directories cannot be deleted remotely; remove them in the Admin UI.')
        raw_ns = peer_id_override if peer_id_override is not None else self._peer_ns(peer)
        ns, wid, root = self._safe_workspace_root(raw_ns, wid)
        if not root.is_dir():
            raise ValueError(f'Workspace "{wid}" does not exist.')
        with self.scheduler.operation(root, busy_timeout=5):
            if self.scheduler.occupied(root, include_operation=False):
                raise ValueError('Stop active editors using this workspace before deleting it.')
            shutil.rmtree(root)
            self._cleanup_engine_state(root)
        return {'deleted': wid, 'peer_id': ns}

    def prune_idle(self, max_age_seconds=None):
        if max_age_seconds is None:
            days = int(self.config_store.data.get('workspace_ttl_days', 14))
            max_age_seconds = max(1, days) * 86400
        cutoff = time.time() - max_age_seconds
        removed = 0
        if not self.base_dir.is_dir():
            return removed
        for nd in self.base_dir.iterdir():
            if not nd.is_dir():
                continue
            for wd in nd.iterdir():
                if not wd.is_dir() or wd.is_symlink():
                    continue
                marker = wd / '.last-used'
                try:
                    lu = marker.stat().st_mtime if marker.is_file() else wd.stat().st_mtime
                except OSError:
                    continue
                if lu >= cutoff:
                    continue
                try:
                    resolved = wd.resolve()
                    with self.scheduler.operation(resolved, busy_timeout=0):
                        if self.scheduler.occupied(resolved, include_operation=False):
                            continue
                        shutil.rmtree(wd)
                        self._cleanup_engine_state(resolved)
                        removed += 1
                except (OSError, ValueError):
                    continue
        return removed

    def prune_filtered_downloads(self, max_age_seconds=3600):
        cutoff = time.time() - max_age_seconds
        removed = 0
        if not self.filtered_dir.is_dir():
            return removed
        for f in self.filtered_dir.iterdir():
            if not f.is_file():
                continue
            try:
                if f.stat().st_mtime < cutoff:
                    f.unlink(missing_ok=True)
                    removed += 1
            except OSError:
                pass
        return removed

    def list_files(self, workspace_id, prefix='', offset=0, limit=200, *, peer=None):
        _, root = self.ensure(workspace_id, peer=peer)
        folder = safe_inside(root, prefix) if prefix else root
        if not folder.is_dir():
            raise ValueError('Requested folder does not exist.')
        if type(offset) is not int or offset < 0 or type(limit) is not int or not (1 <= limit <= 500):
            raise ValueError('Invalid offset/limit pagination parameters.')
        rows = []
        for current, dirs, files in os.walk(folder, followlinks=False):
            cur = pathlib.Path(current)
            dirs[:] = [
                d for d in sorted(dirs)
                if d.lower() not in DENY_PARTS
                and not (cur / d).is_symlink()
                and not (getattr((cur / d).lstat(), 'st_file_attributes', 0) & 0x400)
            ]
            for name in sorted(files):
                fp = cur / name
                rel = fp.relative_to(root).as_posix()
                try:
                    safe_inside(root, rel)
                except ValueError:
                    continue
                rows.append({'path': rel, 'bytes': fp.stat().st_size})
                if len(rows) >= 20000:
                    break
            if len(rows) >= 20000:
                break
        page = rows[offset:offset + limit]
        return {
            'workspace_id': clean_workspace_id(workspace_id),
            'files': page,
            'total': len(rows),
            'next_offset': offset + limit if offset + limit < len(rows) else None,
        }

    def read_text_file(self, workspace_id, rel_path, *, peer=None, max_bytes=256 * 1024):
        _, root = self.ensure(workspace_id, peer=peer)
        target = safe_inside(root, rel_path)
        if not target.is_file():
            raise ValueError(f'File not found: {rel_path}')
        if target.stat().st_size > max_bytes:
            raise ValueError(f'File exceeds {max_bytes // 1024} KB text read limit; use binary pull.')
        try:
            text = target.read_text(encoding='utf-8-sig')
        except UnicodeError:
            raise ValueError('Binary file cannot be read as UTF-8 text; use binary pull.') from None
        if target.suffix.lower() == '.json':
            try:
                text = json.dumps(redact_json(json.loads(text)), ensure_ascii=False, indent=2)
            except ValueError:
                text = redact_text(text)
        else:
            text = redact_text(text)
        return {
            'workspace_id': clean_workspace_id(workspace_id),
            'path': rel_path,
            'sha256': hashlib.sha256(text.encode('utf-8')).hexdigest(),
            'text': text,
        }

    def write_text_files(self, workspace_id, files, *, peer=None):
        """Inline atomic write for 1..20 small UTF-8 text files (<= 256 KB each)."""
        if not isinstance(files, list) or not (1 <= len(files) <= 20):
            raise ValueError('Provide 1 to 20 files to write.')
        wid = clean_workspace_id(workspace_id)
        ws, root = self.ensure(wid, peer=peer)
        if ws.get('read_only'):
            raise ValueError(f'Workspace "{wid}" is read-only.')
        with self.scheduler.operation(root, busy_timeout=15):
            written = []
            for entry in files:
                if not isinstance(entry, dict):
                    raise ValueError('Each file entry must be {path, content}.')
                rel = clean_relative(entry.get('path'))
                content = entry.get('content')
                if not isinstance(content, str):
                    raise ValueError(f'content for {rel} must be a UTF-8 string.')
                raw = content.encode('utf-8')
                if len(raw) > 256 * 1024:
                    raise ValueError(f'{rel} exceeds 256 KB inline write limit; use incremental sync.')
                target = safe_inside(root, rel)
                if target.exists() and not target.is_file():
                    raise ValueError(f'Destination is not a file: {rel}')
                target.parent.mkdir(parents=True, exist_ok=True)
                tmp = target.with_name('.' + target.name + '.' + uuid.uuid4().hex[:8] + '.part')
                try:
                    tmp.write_bytes(raw)
                    os.replace(tmp, target)
                finally:
                    tmp.unlink(missing_ok=True)
                written.append({'path': rel, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()})
            return {'workspace_id': wid, 'written': written}

    def git_pull(self, workspace_id, *, remote='origin', branch=None, peer=None):
        """Safely fast-forward pull a server-approved Git directory (repo hooks & fsmonitor disabled)."""
        ws, root = self.ensure(workspace_id, peer=peer)
        if not ws.get('approved_dir'):
            raise ValueError('git_pull is only available on server-approved Git directories.')
        if ws.get('read_only'):
            raise ValueError(f'Workspace "{ws["id"]}" is read-only.')
        if not ws.get('allow_git_pull', False):
            raise ValueError(f'git_pull is disabled for approved directory "{ws["id"]}".')
        if not (root / '.git').exists():
            raise ValueError(f'Approved directory "{ws["id"]}" is not a Git repository.')

        rem = str(remote or 'origin').strip()
        if not GIT_REMOTE_RE.fullmatch(rem):
            raise ValueError('Invalid Git remote name.')
        br = None
        if branch is not None and str(branch).strip():
            br = str(branch).strip()
            if not GIT_BRANCH_RE.fullmatch(br) or '..' in br or br.endswith(('/', '.', '.lock')):
                raise ValueError('Invalid Git branch name.')

        git_exe = shutil.which('git')
        if not git_exe:
            raise ValueError('git executable is not installed on this host.')

        with self.scheduler.operation(root, busy_timeout=30):
            with tempfile.TemporaryDirectory(prefix='gpumcp-nohooks-') as empty_hooks:
                env = dict(os.environ)
                env['GIT_TERMINAL_PROMPT'] = '0'
                env['GCM_INTERACTIVE'] = 'never'
                env['LC_ALL'] = 'C'

                def _run_git(*gargs, timeout=120):
                    # Disable repository-controlled hooks, fsmonitor, and local file:// protocol.
                    cmd = [
                        git_exe,
                        '-c', f'core.hooksPath={empty_hooks}',
                        '-c', 'core.fsmonitor=false',
                        '-c', 'protocol.file.allow=never',
                        *gargs,
                    ]
                    return subprocess.run(
                        cmd, cwd=root, env=env,
                        capture_output=True, text=True, encoding='utf-8', errors='replace',
                        timeout=timeout, creationflags=0x08000000 if os.name == 'nt' else 0,
                    )

                before_p = _run_git('rev-parse', '--short=12', 'HEAD', timeout=10)
                before_sha = before_p.stdout.strip() if before_p.returncode == 0 else ''

                fetch_p = _run_git('fetch', '--prune', '--no-recurse-submodules', '--', rem, timeout=120)
                if fetch_p.returncode != 0:
                    err = redact_text((fetch_p.stderr or fetch_p.stdout or 'git fetch failed.').strip())[:800]
                    raise ValueError(f'git fetch failed: {err}')

                if br is not None:
                    co_p = _run_git('checkout', '--', br, timeout=60)
                    if co_p.returncode != 0:
                        # Try creating local tracking branch from remote/<br>
                        co2 = _run_git('checkout', '-B', br, f'{rem}/{br}', timeout=60)
                        if co2.returncode != 0:
                            err = redact_text((co2.stderr or co_p.stderr or 'git checkout failed.').strip())[:800]
                            raise ValueError(f'git checkout failed: {err}')

                pull_args = ['pull', '--ff-only', '--no-recurse-submodules', '--', rem]
                if br is not None:
                    pull_args.append(br)
                pull_p = _run_git(*pull_args, timeout=120)
                if pull_p.returncode != 0:
                    err = redact_text((pull_p.stderr or pull_p.stdout or 'git pull --ff-only failed.').strip())[:800]
                    raise ValueError(f'git pull failed: {err}')

                after_p = _run_git('rev-parse', '--short=12', 'HEAD', timeout=10)
                after_sha = after_p.stdout.strip() if after_p.returncode == 0 else ''
                cur_br_p = _run_git('rev-parse', '--abbrev-ref', 'HEAD', timeout=10)
                cur_br = cur_br_p.stdout.strip() if cur_br_p.returncode == 0 else (br or '')
                subj_p = _run_git('log', '-1', '--pretty=%s', timeout=10)
                subj = redact_text(subj_p.stdout.strip())[:240] if subj_p.returncode == 0 else ''
                summary = redact_text((pull_p.stdout or '').strip())[-2000:]
                return {
                    'workspace_id': ws['id'],
                    'remote': rem,
                    'branch': cur_br,
                    'before_commit': before_sha,
                    'after_commit': after_sha,
                    'updated': bool(after_sha and after_sha != before_sha),
                    'subject': subj,
                    'summary': summary,
                }

    def prepare_download(self, workspace_id, rel_path, *, peer=None):
        _, root = self.ensure(workspace_id, peer=peer)
        target = safe_inside(root, rel_path)
        if not target.is_file() or target.stat().st_size > 2 * 1024 ** 3:
            raise ValueError('File is unavailable or exceeds 2 GiB transfer limit.')
        suf = target.suffix.lower()
        if suf in TEXT_SUFFIXES:
            if target.stat().st_size > 8 * 1024 ** 2:
                raise ValueError('Text files > 8 MB cannot be privacy-filtered for download.')
            text = target.read_text(encoding='utf-8-sig', errors='replace')
            if suf == '.json':
                try:
                    text = json.dumps(redact_json(json.loads(text)), ensure_ascii=False, indent=2)
                except ValueError:
                    text = redact_text(text)
            else:
                text = redact_text(text)
            data = text.encode('utf-8')
            digest = hashlib.sha256(data).hexdigest()
            prof_tag = hashlib.sha256(json.dumps(get_active_device_profile(), sort_keys=True).encode()).hexdigest()[:8]
            out = self.filtered_dir / f'{digest}.{prof_tag}{suf}'
            if not out.exists():
                tmp = out.with_suffix('.' + uuid.uuid4().hex[:8] + '.part')
                try:
                    tmp.write_bytes(data)
                    os.replace(tmp, out)
                finally:
                    tmp.unlink(missing_ok=True)
            return out, digest
        if suf in STRIP_MEDIA_SUFFIXES:
            limit = 256 * 1024 ** 2 if suf in ('.glb', '.vrm') else 128 * 1024 ** 2
            if target.stat().st_size > limit:
                raise ValueError('Media file exceeds metadata-stripping size limit.')
            cleaned = strip_image_metadata(target.read_bytes(), suf, max_bytes=limit)
            digest = hashlib.sha256(cleaned).hexdigest()
            out = self.filtered_dir / f'{digest}{suf}'
            if not out.exists():
                tmp = out.with_suffix('.' + uuid.uuid4().hex[:8] + '.part')
                try:
                    tmp.write_bytes(cleaned)
                    os.replace(tmp, out)
                finally:
                    tmp.unlink(missing_ok=True)
            return out, digest
        return target, sha256_file(target)

    def extract_archive(self, workspace_id, archive_path, destination,
                        strip_components=0, expected_sha256=None, *, peer=None):
        ws, root = self.ensure(workspace_id, peer=peer)
        if ws.get('read_only'):
            raise ValueError(f'Workspace "{ws["id"]}" is read-only.')
        if type(strip_components) is not int or not (0 <= strip_components <= 8):
            raise ValueError('strip_components must be 0..8.')
        if expected_sha256 is not None and (not isinstance(expected_sha256, str) or not SHA256_RE.fullmatch(expected_sha256)):
            raise ValueError('expected_sha256 must be 64 hex characters.')
        source = safe_inside(root, archive_path)
        target = safe_inside(root, destination)
        if not source.is_file():
            raise ValueError(f'Archive not found: {archive_path}')
        if not source.name.lower().endswith(('.zip', '.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tar.xz')):
            raise ValueError('Supported archives: zip, tar, tar.gz, tgz, tar.bz2, tar.xz.')
        if target.exists() or target.is_symlink():
            raise ValueError('Destination already exists; choose a new folder.')
        target.parent.mkdir(parents=True, exist_ok=True)

        max_files = 100_000
        max_entry_bytes = MAX_ARCHIVE_ENTRY_BYTES
        max_bytes = MAX_ARCHIVE_TOTAL_BYTES
        with self.scheduler.operation(root, busy_timeout=30):
            with source.open('rb') as stream:
                if expected_sha256:
                    actual = hashlib.file_digest(stream, 'sha256').hexdigest()
                    if actual != expected_sha256.lower():
                        raise ValueError('Archive SHA-256 mismatch.')
                    stream.seek(0)
                stage = pathlib.Path(tempfile.mkdtemp(prefix='.extract-', dir=target.parent))
                files_cnt = entries_cnt = total_bytes = 0
                try:
                    def prep(name, size, is_dir):
                        nonlocal files_cnt, entries_cnt
                        entries_cnt += 1
                        if entries_cnt > max_files:
                            raise ValueError('Archive exceeds entry limit.')
                        cleaned = name.rstrip('/') if is_dir else name
                        clean_relative(cleaned)
                        parts = cleaned.split('/')[strip_components:]
                        if not parts:
                            if is_dir:
                                return None
                            raise ValueError('strip_components discards a file.')
                        rel = '/'.join(parts)
                        clean_relative(rel)
                        dest = safe_inside(stage, rel)
                        if is_dir:
                            dest.mkdir(parents=True, exist_ok=True)
                            return None
                        if size < 0 or size > max_entry_bytes or total_bytes + size > max_bytes:
                            raise ValueError('Archive exceeds extracted size limit.')
                        files_cnt += 1
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        return dest

                    def bounded_copy(reader, dest):
                        nonlocal total_bytes
                        written = 0
                        with dest.open('xb') as w:
                            while True:
                                step = min(1024 * 1024, max_entry_bytes - written + 1, max_bytes - total_bytes + 1)
                                chunk = reader.read(step)
                                if not chunk:
                                    break
                                written += len(chunk)
                                total_bytes += len(chunk)
                                if written > max_entry_bytes:
                                    raise ValueError('Archive entry exceeds extracted size limit.')
                                if total_bytes > max_bytes:
                                    raise ValueError('Archive exceeds extracted size limit.')
                                w.write(chunk)

                    if source.name.lower().endswith('.zip'):
                        with zipfile.ZipFile(stream) as zf:
                            for m in zf.infolist():
                                mode = m.external_attr >> 16
                                if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR) or (m.flag_bits & 1):
                                    raise ValueError('Encrypted or special archive entries are not supported.')
                                dest = prep(m.filename, m.file_size, m.is_dir())
                                if dest is not None:
                                    with zf.open(m) as r:
                                        bounded_copy(r, dest)
                    else:
                        with tarfile.open(fileobj=stream, mode='r|*') as tf:
                            for m in tf:
                                if not (m.isfile() or m.isdir()) or m.sparse is not None:
                                    raise ValueError('Special/link tar entries are not supported.')
                                dest = prep(m.name, m.size, m.isdir())
                                if dest is not None:
                                    r = tf.extractfile(m)
                                    if r is None:
                                        raise ValueError('Archive entry could not be extracted.')
                                    with r:
                                        bounded_copy(r, dest)
                    if files_cnt == 0:
                        raise ValueError('Archive contained no files.')
                    os.rename(stage, target)
                    return {'destination': destination, 'files': files_cnt, 'bytes': total_bytes}
                except (zipfile.BadZipFile, tarfile.TarError, EOFError) as exc:
                    raise ValueError(f'Invalid or corrupted archive: {exc}') from None
                finally:
                    if stage.exists():
                        shutil.rmtree(stage, ignore_errors=True)
