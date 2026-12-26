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
import shlex
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time
import uuid
import zipfile

from gpu_mcp.config import SLUG_RE
from gpu_mcp.deps import run_deps_locked
from gpu_mcp.fingerprint import get_active_device_profile
from gpu_mcp.privacy import redact_json, redact_text, strip_image_metadata
from gpu_mcp.sandbox import cleanup_workspace_sandbox

WORKSPACE_ID_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
SHA256_RE = re.compile(r'^[a-fA-F0-9]{64}$')
GIT_REMOTE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
GIT_BRANCH_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$')
# Safe Git subcommands allowed on approved Git directories (never `config`, `worktree`, `clone`,
# `init`, `submodule`, `difftool`, `mergetool`, `daemon`, `shell`, `credential*`, `filter-branch`, `gh`).
GIT_RO_SUBCOMMANDS = frozenset({
    'status', 'diff', 'log', 'show', 'rev-parse', 'rev-list', 'ls-files',
    'blame', 'shortlog', 'describe', 'grep', 'reflog', 'merge-base', 'cat-file', 'name-rev',
})
GIT_RW_SUBCOMMANDS = GIT_RO_SUBCOMMANDS | frozenset({
    'branch', 'tag', 'fetch', 'pull', 'push', 'ls-remote', 'checkout', 'switch', 'restore',
    'add', 'rm', 'mv', 'commit', 'merge', 'rebase', 'cherry-pick', 'revert',
    'reset', 'stash', 'clean', 'remote', 'apply',
})
GIT_BLOCKED_LONG_FLAGS = frozenset({
    '--config', '--config-env', '--exec-path', '--git-dir', '--work-tree',
    '--namespace', '--super-prefix', '--bare', '--separate-git-dir',
    '--upload-pack', '--receive-pack', '--exec', '--ext-diff', '--textconv',
    '--no-index', '--template', '--paginate', '--output', '--recurse-submodules',
    '--file', '--pathspec-from-file', '--exclude-from', '--exclude-per-directory',
    '--open-files-in-pager', '--contents', '--ignore-revs-file', '--filters',
    '--build-fake-ancestor', '--repo', '--interactive', '--gpg-sign', '--sign',
    '--signed', '--reedit-message', '--reuse-message', '--edit', '--edit-description',
    '--edit-todo', '--ext-cmd', '--filter-to', '--unsafe-paths', '--directory',
    '--follow-symlinks', '--patch', '--local-env-vars',
})
# Safe exact flags that happen to be prefixes of a blocked long flag above.
GIT_ALLOWED_PREFIX_EXCEPTIONS = frozenset({'--exclude', '--follow', '--filter'})
GIT_BLOCKED_SHORT_FLAGS = {
    'rebase': frozenset({'x', 'i'}),
    'commit': frozenset({'F', 't', 'e', 'S', 'c', 'C'}),
    'tag': frozenset({'F', 'e', 's', 'u'}),
    'merge': frozenset({'F', 'e', 'S'}),
    'pull': frozenset({'e', 'S'}),
    'cherry-pick': frozenset({'e', 'S'}),
    'revert': frozenset({'e', 'S'}),
    'add': frozenset({'e', 'i', 'p'}),
    'clean': frozenset({'i'}),
    'grep': frozenset({'f', 'O'}),
    'ls-files': frozenset({'X'}),
    'blame': frozenset({'S'}),
    'diff': frozenset({'o'}),
    'log': frozenset({'o'}),
    'show': frozenset({'o'}),
}
# Strict allowlist of repo-local .git/config sections & keys (blocks config-based RCE like
# core.hooksPath, core.sshCommand, core.fsmonitor, filter.*, diff.*, merge.*, credential.*, remote.*.uploadpack, include.*).
GIT_CONFIG_ALLOWED = {
    'core': frozenset({
        'repositoryformatversion', 'filemode', 'bare', 'logallrefupdates', 'symlinks',
        'ignorecase', 'autocrlf', 'safecrlf', 'eol', 'longpaths', 'precomposeunicode',
        'quotepath', 'hidedotfiles', 'compression', 'trustctime', 'checkstat',
        'untrackedcache', 'splitindex', 'commitgraph', 'multipackindex',
        'fscache', 'preloadindex', 'abbrev', 'sparsecheckout', 'sparsecheckoutcone',
        'protectntfs', 'protecthfs', 'packedgitlimit', 'packedgitwindowsize',
        'deltabaselimit', 'bigfilethreshold',
    }),
    'remote': frozenset({
        'url', 'pushurl', 'fetch', 'push', 'tagopt', 'prune', 'prunetags',
        'mirror', 'skipfetchall', 'skipdefaultupdate', 'gh-resolved',
    }),
    'branch': frozenset({
        'remote', 'pushremote', 'merge', 'rebase', 'description',
        'autosetupmerge', 'autosetuprebase', 'vscode-merge-base', 'gk-last-accessed',
    }),
    'user': frozenset({'name', 'email'}),
    'pull': frozenset({'rebase', 'ff', 'twohead'}),
    'push': frozenset({'default', 'autosetupremote', 'followtags'}),
    'fetch': frozenset({'prune', 'prunetags', 'parallel', 'recursesubmodules'}),
    'merge': frozenset({'ff', 'conflictstyle', 'verbosity', 'stat'}),
    'rebase': frozenset({'autostash', 'autosquash', 'stat', 'missingcommitscheck', 'updaterefs'}),
    'init': frozenset({'defaultbranch'}),
    'status': frozenset({'showuntrackedfiles', 'submodulesummary', 'branch', 'short'}),
    'color': frozenset({'ui', 'status', 'branch', 'diff', 'interactive'}),
    'gc': frozenset({
        'auto', 'autopacklimit', 'autodetach', 'pruneexpire',
        'reflogexpire', 'reflogexpireunreachable', 'writecommitgraph',
    }),
    'pack': frozenset({
        'threads', 'window', 'depth', 'windowmemory', 'deltacachesize',
        'packsizelimit', 'usebitmaps', 'usesparse',
    }),
    'rerere': frozenset({'enabled', 'autoupdate'}),
    'advice': frozenset({
        'detachedhead', 'statushints', 'pushupdaterejected', 'skippedcherrypicks',
        'addignoredfile', 'addembeddedrepo', 'updatesparsepath', 'diverging',
        'implicitidentity', 'resolvestatus',
    }),
    'lfs': frozenset({'repositoryformatversion'}),
    'submodule': frozenset({'active', 'url'}),
}
GIT_SAFE_URL_PREFIXES = ('https://', 'ssh://', 'git@')
GIT_RAW_URL_RE = re.compile(r'(?i)(?:[a-z][a-z0-9+.-]*://|(?<![\w@])[^\s/@:=]+@[A-Za-z0-9.-]+:)')
GIT_NET_VALUE_FLAGS = frozenset({
    '--depth', '--deepen', '--shallow-since', '--shallow-exclude', '--negotiation-tip',
    '--refmap', '--jobs', '-j', '--push-option', '-o', '--server-option', '--filter',
})
RESERVED_WIN_RE = re.compile(r'^(con|nul|prn|aux|com[1-9]|lpt[1-9])(\.|$)', re.I)
MAX_ARCHIVE_ENTRY_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_TOTAL_BYTES = 32 * 1024 ** 3

# Protected engine/build caches never exposed or wiped during incremental sync.
DENY_PARTS = frozenset({
    '.git', '.svn', '.godot', 'node_modules', '__pycache__', '.venv', 'venv',
    '.m2', '.cargo-cache', '.gomodcache', '.yarn',
    '.ssh', '.aws', '.kube', '.gnupg', '.codex', '.claude', '.agent_bridge',
    'library', 'temp', 'logs', 'usersettings',
    'intermediate', 'saved', 'binaries', 'deriveddatacache',
})
DENY_SUFFIX = frozenset({
    '.exe', '.dll', '.pyd', '.so', '.dylib', '.drv', '.sys', '.ocx', '.cpl', '.msi',
    '.bat', '.cmd', '.vbs', '.com', '.scr',
    '.jar', '.war', '.ear', '.class', '.phar',
    '.lnk', '.pem', '.key', '.pfx', '.p12', '.log',
})
DENY_NAMES = frozenset({
    'credentials.json', 'secrets.json',
    'id_rsa', 'id_ed25519', 'id_ecdsa',
    '.netrc', '.npmrc', '.pypirc', '.git-credentials', '.last-used',
    '.lfsconfig', '.gitmodules',
    '.yarnrc', '.yarnrc.yml', 'pnpm-workspace.yaml',
    '.pnpmfile.cjs', 'pnpmfile.cjs', '.pnpmfile.js', 'pnpmfile.js', '.pnpmfile.mjs', 'pnpmfile.mjs',
    'pip.conf', 'pip.ini',
})
TEXT_SUFFIXES = frozenset({
    '.json', '.txt', '.md', '.csv', '.yaml', '.yml', '.toml', '.ini', '.cfg',
    '.gd', '.py', '.sh', '.ps1', '.cs', '.cpp', '.h', '.hpp', '.hlsl', '.glsl', '.gdshader',
    '.shader', '.gltf', '.obj', '.mtl', '.usda', '.xml', '.import', '.meta',
    '.uxml', '.uss', '.godot', '.tscn', '.tres', '.uproject', '.uplugin',
    '.html', '.js', '.ts', '.css', '.svg',
})
STRIP_MEDIA_SUFFIXES = frozenset({'.png', '.jpg', '.jpeg', '.webp', '.glb', '.vrm'})


def _rmtree_force(path):
    """Remove a directory tree even if it contains read-only files/dirs (e.g. Go `.gomodcache` 0444/0555)."""
    def _on_err(func, p, _exc_info):
        try:
            if not os.path.islink(p):
                os.chmod(p, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                parent = os.path.dirname(p)
                if parent and not os.path.islink(parent):
                    os.chmod(parent, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            func(p)
        except OSError:
            pass
    try:
        shutil.rmtree(path, onexc=_on_err)
    except TypeError:  # Python < 3.12 fallback
        shutil.rmtree(path, onerror=_on_err)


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
            raw_git = approved.get('allow_git')
            if raw_git is None:
                raw_git = approved.get('allow_git_pull', True)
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
                'allow_git': False if read_only else bool(raw_git),
                'allow_git_pull': False if read_only else bool(raw_git),
                'allow_deps': False if read_only else bool(peer_has_sandbox and approved.get('allow_deps', True)),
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
            'allow_deps': peer_has_sandbox,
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
                raw_git = d.get('allow_git')
                if raw_git is None:
                    raw_git = d.get('allow_git_pull', True)
                rows.append({
                    'workspace_id': d['id'],
                    'kind': 'approved_dir',
                    'read_only': ro,
                    'allow_scripts': bool(peer_has_sandbox and d.get('allow_scripts', True)),
                    'allow_git': False if ro else bool(raw_git),
                    'allow_deps': False if ro else bool(peer_has_sandbox and d.get('allow_deps', True)),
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
            _rmtree_force(root)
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
                        _rmtree_force(wd)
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

    @staticmethod
    def _is_unsafe_git_path_token(value):
        s = str(value or '')
        low = s.lower()
        if low.startswith(('file://', 'ext::', 'fd::')) or 'ext::' in low:
            return 'Local file:// and ext:: Git protocols are blocked.'
        if GIT_RAW_URL_RE.search(s):
            return 'Arbitrary remote URLs are blocked; use a pre-configured named Git remote.'
        if re.match(r'^[a-zA-Z]:', s) or s.startswith(('/', '\\', '~')):
            return 'Absolute or home-relative host paths are not allowed in git arguments.'
        if '../' in s or '..\\' in s or s == '..' or s.endswith(('/..', '\\..')):
            return 'Parent directory traversal (..) is not allowed in git arguments.'
        return None

    @staticmethod
    def _strip_git_config_inline_comment(val):
        """Strip unquoted inline `#` / `;` comments from a Git config value."""
        out = []
        in_quote = False
        esc = False
        for ch in val:
            if esc:
                out.append(ch)
                esc = False
                continue
            if ch == '\\' and in_quote:
                out.append(ch)
                esc = True
                continue
            if ch == '"':
                in_quote = not in_quote
                out.append(ch)
                continue
            if not in_quote and ch in ('#', ';'):
                break
            out.append(ch)
        s = ''.join(out).strip()
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            s = s[1:-1]
        return s

    @classmethod
    def _audit_repo_git_dir(cls, root):
        """Audit .git tree (no symlinks anywhere), .git/config allowlist, and .lfsconfig; returns configured remotes."""
        root = pathlib.Path(root).resolve()
        git_dir = root / '.git'
        try:
            st = os.lstat(git_dir)
        except OSError:
            raise ValueError('Approved directory is not a Git repository.') from None
        if stat.S_ISLNK(st.st_mode) or (os.name == 'nt' and bool(getattr(st, 'st_file_attributes', 0) & 0x400)):
            raise ValueError('Symlink/reparse .git directories are not allowed.')
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError('Only standard local .git directories are supported (gitdir files are blocked).')

        # Walk the entire .git directory without following links; block ANY internal symlink/reparse point.
        for cur_root, dirnames, filenames in os.walk(git_dir, followlinks=False):
            cur = pathlib.Path(cur_root)
            for name in (*dirnames, *filenames):
                try:
                    est = os.lstat(cur / name)
                except OSError:
                    raise ValueError('Unreadable entry inside .git directory.') from None
                if stat.S_ISLNK(est.st_mode) or (os.name == 'nt' and bool(getattr(est, 'st_file_attributes', 0) & 0x400)):
                    raise ValueError('Symlink/reparse point inside .git directory is blocked.')

        # Audit optional .lfsconfig in repo root (block symlink or localhost/private-IP/non-HTTPS SSRF).
        lfs_cfg = root / '.lfsconfig'
        if lfs_cfg.exists() or lfs_cfg.is_symlink():
            lst = os.lstat(lfs_cfg)
            if stat.S_ISLNK(lst.st_mode) or (os.name == 'nt' and bool(getattr(lst, 'st_file_attributes', 0) & 0x400)) or not stat.S_ISREG(lst.st_mode):
                raise ValueError('Invalid .lfsconfig file.')
            if lst.st_size > 64 * 1024:
                raise ValueError('.lfsconfig exceeds 64 KB safety limit.')
            lfs_text = lfs_cfg.read_text(encoding='utf-8', errors='replace')
            lfs_low = lfs_text.lower()
            if any(bad in lfs_low for bad in ('http://', 'file://', 'ext::', 'fd::', '127.', 'localhost', '::1', '169.254.', '10.', '192.168.', '100.')):
                raise ValueError('Unsafe URL in .lfsconfig is blocked.')
            for ln in lfs_text.splitlines():
                if '=' in ln and ln.split('=', 1)[1].strip().startswith('!'):
                    raise ValueError('Executable command in .lfsconfig is blocked.')

        configured_remotes = set()
        cfg_path = git_dir / 'config'
        if cfg_path.exists():
            cst = os.lstat(cfg_path)
            if stat.S_ISLNK(cst.st_mode) or (os.name == 'nt' and bool(getattr(cst, 'st_file_attributes', 0) & 0x400)) or not stat.S_ISREG(cst.st_mode):
                raise ValueError('Invalid .git/config file.')
            if cst.st_size > 256 * 1024:
                raise ValueError('.git/config exceeds 256 KB safety limit.')
            raw_text = cfg_path.read_text(encoding='utf-8', errors='replace')
            section = None
            subsection = None
            buf = ''
            for raw_line in raw_text.splitlines():
                stripped = raw_line.strip()
                if not buf:
                    if not stripped or stripped.startswith(('#', ';')):
                        continue
                if stripped.endswith('\\') and not stripped.endswith('\\\\'):
                    buf += stripped[:-1]
                    continue
                line = (buf + stripped).strip()
                buf = ''
                if not line or line.startswith(('#', ';')):
                    continue
                if line.startswith('['):
                    m = re.match(r'^\[([A-Za-z0-9-]+)(?:\s+"([^"]*)")?\]\s*(?:[#;].*)?$', line)
                    if not m:
                        raise ValueError('Unsupported or malformed section header in .git/config.')
                    section = m.group(1).lower()
                    subsection = m.group(2)
                    if section not in GIT_CONFIG_ALLOWED:
                        raise ValueError(f'Unsafe .git/config section "[{section}]" is blocked for remote git operations.')
                    if section == 'remote' and subsection and GIT_REMOTE_RE.fullmatch(subsection):
                        configured_remotes.add(subsection)
                    continue
                if section is None:
                    raise ValueError('Malformed .git/config entry outside a section.')
                if '=' in line:
                    k, v = line.split('=', 1)
                    key = k.strip().lower()
                    val = cls._strip_git_config_inline_comment(v)
                else:
                    key = cls._strip_git_config_inline_comment(line).lower()
                    val = 'true'
                if key not in GIT_CONFIG_ALLOWED[section]:
                    raise ValueError(f'Unsafe .git/config key "{section}.{key}" is blocked for remote git operations.')
                vlow = val.lower()
                if val.startswith('!') or 'ext::' in vlow or vlow.startswith(('file://', 'fd::')):
                    raise ValueError(f'Unsafe .git/config value in "{section}.{key}" is blocked.')
                if section in ('remote', 'submodule') and key in ('url', 'pushurl'):
                    if not val.startswith(GIT_SAFE_URL_PREFIXES) or any(ch.isspace() for ch in val):
                        raise ValueError(f'Unsafe Git remote URL in .git/config "{section}.{key}"; only https://, ssh://, or git@ are allowed.')
            if buf:
                raise ValueError('Malformed trailing continuation in .git/config.')
        return configured_remotes

    @classmethod
    def _validate_git_args(cls, args=None, cmd=None, *, read_only=False):
        """Parse and validate Git arguments; strictly blocks `gh`, RCE flags, raw URLs, config edits, and path escapes."""
        if (args is None) == (cmd is None):
            raise ValueError('Provide exactly one of: args (list[str]) or cmd (str).')
        if cmd is not None:
            if not isinstance(cmd, str) or not (1 <= len(cmd.strip()) <= 8192) or '\x00' in cmd:
                raise ValueError('git cmd must be a non-empty string <= 8 KB.')
            if '\n' in cmd or '\r' in cmd:
                raise ValueError('Single-line git command expected (pass args list for multiline messages).')
            try:
                tokens = shlex.split(cmd.strip(), posix=(os.name != 'nt'))
            except ValueError as exc:
                raise ValueError(f'Malformed git cmd syntax: {exc}') from None
            if os.name == 'nt':
                tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'") else t for t in tokens]
        else:
            if not isinstance(args, list) or not (1 <= len(args) <= 64):
                raise ValueError('git args must be a non-empty list of <= 64 strings.')
            tokens = []
            for a in args:
                if not isinstance(a, str) or len(a) > 8192 or '\x00' in a:
                    raise ValueError('Each git arg must be a clean string <= 8192 chars.')
                tokens.append(a)
        if not tokens:
            raise ValueError('git command cannot be empty.')

        first_low = pathlib.PurePath(tokens[0]).name.lower()
        if first_low in ('gh', 'gh.exe'):
            raise ValueError('gh (GitHub CLI) is strictly blocked; only git operations are permitted.')
        if first_low in ('git', 'git.exe'):
            tokens = tokens[1:]
        if not tokens:
            raise ValueError('Specify a git subcommand (e.g. status, pull, push, commit, diff, log).')

        sub = tokens[0].lower()
        if sub in ('gh', 'gh.exe'):
            raise ValueError('gh (GitHub CLI) is strictly blocked; only git operations are permitted.')
        if sub.startswith('-'):
            raise ValueError('Global git options before the subcommand are not allowed.')

        rest = tokens[1:]
        # Restrict `git remote` strictly to read-only inspection on all directories (prevents URL injection/exfil).
        if sub == 'remote':
            ok_remote = (
                not rest
                or rest in (['-v'], ['--verbose'])
                or (len(rest) == 2 and rest[0] in ('show', 'get-url') and bool(GIT_REMOTE_RE.fullmatch(rest[1])))
            )
            if not ok_remote:
                raise ValueError('Only read-only `git remote` inspection (list, -v, show, get-url) is allowed.')
            return [sub, *rest]

        if read_only and sub not in GIT_RO_SUBCOMMANDS:
            # Allow strictly read-only inspection modes of branch/tag on read-only repos.
            ro_inspect_ok = False
            if sub == 'branch' and all(t in ('-a', '--all', '-r', '--remotes', '-v', '-vv', '--verbose', '--list', '--show-current') for t in rest):
                ro_inspect_ok = True
            elif sub == 'tag' and all(t in ('-l', '--list', '-n') for t in rest):
                ro_inspect_ok = True
            if not ro_inspect_ok:
                if sub in GIT_RW_SUBCOMMANDS:
                    raise ValueError(f'Workspace is read-only; mutating or network git subcommand "{sub}" is blocked.')
                raise ValueError(f'Git subcommand "{sub}" is not permitted.')
        elif sub not in GIT_RW_SUBCOMMANDS:
            raise ValueError(f'Git subcommand "{sub}" is not permitted.')

        blocked_shorts = GIT_BLOCKED_SHORT_FLAGS.get(sub, frozenset())
        after_dd = False
        expect_text_val = False
        expect_net_val = False
        net_positionals = []
        for tok in rest:
            if expect_text_val:
                expect_text_val = False
                continue
            if expect_net_val:
                expect_net_val = False
                err = cls._is_unsafe_git_path_token(tok)
                if err:
                    raise ValueError(err)
                continue
            if not after_dd and tok == '--':
                after_dd = True
                continue
            if not after_dd and tok.startswith('--'):
                low = tok.lower()
                opt_name, has_eq, _ = low.partition('=')
                if (len(opt_name) < 4
                        or opt_name in GIT_BLOCKED_LONG_FLAGS
                        or (opt_name not in GIT_ALLOWED_PREFIX_EXCEPTIONS
                            and any(b.startswith(opt_name) for b in GIT_BLOCKED_LONG_FLAGS))):
                    raise ValueError(f'Disallowed or abbreviated git option: {tok}')
                if has_eq:
                    raw_val = tok.split('=', 1)[1]
                    if opt_name not in ('--message', '--grep', '--author', '--committer', '--format', '--pretty'):
                        err = cls._is_unsafe_git_path_token(raw_val)
                        if err:
                            raise ValueError(err)
                elif opt_name in ('--message', '--grep', '--author', '--committer', '--format', '--pretty'):
                    expect_text_val = True
                elif sub in ('fetch', 'pull', 'push', 'ls-remote') and opt_name in GIT_NET_VALUE_FLAGS:
                    expect_net_val = True
                continue
            if not after_dd and tok.startswith('-') and len(tok) > 1:
                # Handle `-m` message flag (inline `-mmsg`, separate `-m msg`, or clustered `-am msg`).
                if sub in ('commit', 'tag', 'merge', 'stash') and 'm' in tok[1:]:
                    pre_m, _, post_m = tok[1:].partition('m')
                    if blocked_shorts:
                        for ch in pre_m:
                            if ch in blocked_shorts:
                                raise ValueError(f'Disallowed git short option "-{ch}" for git {sub}.')
                    if not post_m:
                        expect_text_val = True
                    continue
                if tok in ('-G', '-S', '-L') and sub in ('log', 'diff', 'show', 'grep'):
                    expect_text_val = True
                    continue
                if sub in ('fetch', 'pull', 'push', 'ls-remote') and tok in GIT_NET_VALUE_FLAGS:
                    expect_net_val = True
                    continue
                if blocked_shorts:
                    for ch in tok[1:]:
                        if ch in blocked_shorts:
                            raise ValueError(f'Disallowed git short option "-{ch}" for git {sub}.')
                # Still inspect any embedded path/protocol/URL payload in short options (e.g. -o/etc/passwd)
                err = cls._is_unsafe_git_path_token(tok[2:])
                if err:
                    raise ValueError(err)
                continue

            # Positional argument or pathspec
            err = cls._is_unsafe_git_path_token(tok)
            if err:
                raise ValueError(err)
            if sub in ('fetch', 'pull', 'push', 'ls-remote'):
                net_positionals.append(tok)

        if sub in ('fetch', 'pull', 'push', 'ls-remote') and net_positionals:
            if not GIT_REMOTE_RE.fullmatch(net_positionals[0]):
                raise ValueError('Git remote target must be a pre-configured named remote (no arbitrary URLs or paths).')
        return [sub, *rest]

    def _run_git_locked(self, ws, root, git_args, *, timeout_seconds=120):
        """Execute pre-validated git_args on `root` while caller holds `self.scheduler.operation(root)`."""
        configured_remotes = self._audit_repo_git_dir(root)
        git_exe = shutil.which('git')
        if not git_exe:
            raise ValueError('git executable is not installed on this host.')

        sub = git_args[0]
        if sub in ('fetch', 'pull', 'push', 'ls-remote'):
            # Verify any explicit remote argument matches a pre-configured remote in .git/config.
            after_dd = False
            skip_next = False
            net_pos = []
            for tok in git_args[1:]:
                if skip_next:
                    skip_next = False
                    continue
                if not after_dd and tok == '--':
                    after_dd = True
                    continue
                if not after_dd and tok.startswith('-'):
                    low = tok.lower()
                    if '=' not in low and low in GIT_NET_VALUE_FLAGS:
                        skip_next = True
                    continue
                net_pos.append(tok)
            if net_pos:
                check_remotes = net_pos if any(t.lower() == '--multiple' for t in git_args[1:]) else [net_pos[0]]
                for rem_tok in check_remotes:
                    if rem_tok not in configured_remotes:
                        raise ValueError(f'Unknown Git remote "{rem_tok}"; only pre-configured remotes in .git/config are permitted.')

        if sub == 'apply':
            after_dd = False
            patch_count = 0
            for tok in git_args[1:]:
                if not after_dd and tok == '--':
                    after_dd = True
                    continue
                if not after_dd and tok.startswith('-'):
                    continue
                safe_inside(root, tok)
                patch_count += 1
            if patch_count == 0:
                raise ValueError('git apply requires at least one workspace-relative patch file path.')

        extra_safe = ['--no-recurse-submodules'] if sub in ('fetch', 'pull', 'checkout', 'switch') and '--no-recurse-submodules' not in git_args else []
        prof = get_active_device_profile() or {}
        tz_val = str(prof.get('timezone') or 'UTC')
        with tempfile.TemporaryDirectory(prefix='gpumcp-nohooks-') as empty_hooks:
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GIT_')}
            env.update({
                'GIT_TERMINAL_PROMPT': '0',
                'GCM_INTERACTIVE': 'never',
                'GIT_SSH_COMMAND': 'ssh -oBatchMode=yes',
                'LC_ALL': 'C',
                'TZ': tz_val,
                'GIT_PAGER': 'cat',
                'GIT_EDITOR': 'false',
                'GIT_SEQUENCE_EDITOR': 'false',
                'GIT_ALLOW_PROTOCOL': 'https:ssh',
            })
            full_cmd = [
                git_exe,
                '-c', f'core.hooksPath={empty_hooks}',
                '-c', 'core.fsmonitor=false',
                '-c', 'core.symlinks=false',
                '-c', 'core.pager=cat',
                '-c', 'core.editor=false',
                '-c', 'sequence.editor=false',
                '-c', 'core.askPass=',
                '-c', 'core.gitProxy=',
                '-c', 'diff.external=',
                '-c', 'protocol.allow=never',
                '-c', 'protocol.https.allow=always',
                '-c', 'protocol.ssh.allow=always',
                '-c', 'protocol.file.allow=never',
                '-c', 'protocol.ext.allow=never',
                '-c', 'gpg.program=false',
                '-c', 'gpg.ssh.program=false',
                '-c', 'gpg.x509.program=false',
                '-c', 'commit.gpgSign=false',
                '-c', 'tag.gpgSign=false',
                '-c', 'submodule.recurse=false',
                '--no-pager',
                sub, *extra_safe, *git_args[1:],
            ]
            try:
                proc = subprocess.run(
                    full_cmd, cwd=root, env=env, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, encoding='utf-8', errors='replace',
                    timeout=timeout_seconds, creationflags=0x08000000 if os.name == 'nt' else 0,
                )
            except subprocess.TimeoutExpired:
                raise ValueError(f'git {sub} timed out after {timeout_seconds}s.') from None

            root_str = str(root)
            root_posix = root_str.replace('\\', '/')
            rflags = re.IGNORECASE if os.name == 'nt' else 0
            def _scrub_root(txt):
                s = re.sub(re.escape(root_str), '[workspace]', txt or '', flags=rflags)
                if root_posix != root_str:
                    s = re.sub(re.escape(root_posix), '[workspace]', s, flags=rflags)
                return redact_text(s)

            out_text = _scrub_root(proc.stdout)
            err_text = _scrub_root(proc.stderr)
            if proc.returncode != 0:
                msg = (err_text or out_text or f'git {sub} exited with code {proc.returncode}').strip()[:1200]
                raise ValueError(f'git {sub} failed (exit {proc.returncode}): {msg}')
            return {
                'workspace_id': ws['id'],
                'subcommand': sub,
                'exit_code': 0,
                'stdout': out_text[-16000:],
                'stderr': err_text[-4000:],
                'truncated': len(out_text) > 16000,
            }

    def git_run(self, workspace_id, *, args=None, cmd=None, timeout_seconds=120, peer=None):
        """Run a validated Git operation on a server-approved Git directory (repo hooks disabled; gh strictly blocked)."""
        ws, root = self.ensure(workspace_id, peer=peer)
        if not ws.get('approved_dir'):
            raise ValueError('git operations are only available on server-approved Git directories.')
        if type(timeout_seconds) is not int or not (5 <= timeout_seconds <= 600):
            raise ValueError('timeout_seconds must be an integer between 5 and 600.')

        read_only = bool(ws.get('read_only', False))
        if not read_only and not ws.get('allow_git', False):
            raise ValueError(f'Git operations are disabled for approved directory "{ws["id"]}".')

        git_args = self._validate_git_args(args=args, cmd=cmd, read_only=read_only)
        with self.scheduler.operation(root, busy_timeout=30):
            return self._run_git_locked(ws, root, git_args, timeout_seconds=timeout_seconds)

    def git_pull(self, workspace_id, *, remote='origin', branch=None, peer=None):
        """Convenience fast-forward pull on a server-approved Git directory (atomic lock; repo hooks disabled)."""
        ws, root = self.ensure(workspace_id, peer=peer)
        if not ws.get('approved_dir'):
            raise ValueError('git_pull is only available on server-approved Git directories.')
        if ws.get('read_only'):
            raise ValueError(f'Workspace "{ws["id"]}" is read-only.')
        if not ws.get('allow_git', False):
            raise ValueError(f'Git operations are disabled for approved directory "{ws["id"]}".')

        rem = str(remote or 'origin').strip()
        if not GIT_REMOTE_RE.fullmatch(rem):
            raise ValueError('Invalid Git remote name.')
        br = None
        if branch is not None and str(branch).strip():
            br = str(branch).strip()
            if not GIT_BRANCH_RE.fullmatch(br) or '..' in br or br.endswith(('/', '.', '.lock')):
                raise ValueError('Invalid Git branch name.')

        with self.scheduler.operation(root, busy_timeout=30):
            before_sha = ''
            try:
                before_sha = self._run_git_locked(ws, root, ['rev-parse', '--short=12', 'HEAD'], timeout_seconds=15)['stdout'].strip()
            except ValueError:
                pass

            self._run_git_locked(ws, root, ['fetch', '--prune', '--', rem], timeout_seconds=120)
            if br is not None:
                try:
                    self._run_git_locked(ws, root, ['checkout', '--', br], timeout_seconds=60)
                except ValueError:
                    self._run_git_locked(ws, root, ['checkout', '-B', br, f'{rem}/{br}'], timeout_seconds=60)

            pull_args = ['pull', '--ff-only', '--', rem]
            if br is not None:
                pull_args.append(br)
            pull_res = self._run_git_locked(ws, root, pull_args, timeout_seconds=120)

            after_sha = self._run_git_locked(ws, root, ['rev-parse', '--short=12', 'HEAD'], timeout_seconds=15)['stdout'].strip()
            cur_br = self._run_git_locked(ws, root, ['rev-parse', '--abbrev-ref', 'HEAD'], timeout_seconds=15)['stdout'].strip()
            subj = self._run_git_locked(ws, root, ['log', '-1', '--pretty=%s'], timeout_seconds=15)['stdout'].strip()[:240]
            return {
                'workspace_id': ws['id'],
                'remote': rem,
                'branch': cur_br or (br or ''),
                'before_commit': before_sha,
                'after_commit': after_sha,
                'updated': bool(after_sha and after_sha != before_sha),
                'subject': subj,
                'summary': pull_res['stdout'][-2000:].strip(),
            }

    def deps_install(self, workspace_id, *, args=None, cmd=None, subdir=None, python_version=None, timeout_seconds=300, peer=None):
        """Install or download project dependencies inside a writable workspace (zero-host-RCE)."""
        ws, root = self.ensure(workspace_id, peer=peer)
        if ws.get('read_only'):
            raise ValueError(f'Workspace "{ws["id"]}" is read-only; dependency installation is blocked.')
        if not ws.get('allow_deps', True):
            raise ValueError(f'Dependency installation is disabled for workspace "{ws["id"]}".')
        with self.config_store.lock:
            configured_py = (self.config_store.data.get('engines', {}).get('sandbox_python') or '').strip()
        with self.scheduler.operation(root, busy_timeout=30):
            res = run_deps_locked(
                root, args=args, cmd=cmd, subdir=subdir,
                python_version=python_version, timeout_seconds=timeout_seconds,
                configured_python=configured_py,
            )
            res['workspace_id'] = ws['id']
            return res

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
