"""Pure content-addressed incremental file synchronization (zero Git dependency).

Protocol:
  1. POST /api/v2/sync/plan    -> send manifest [{path, sha256, bytes}], get plan_id + missing_blobs
  2. PUT  /api/v2/sync/blob/<sha256> -> raw binary streaming upload (chunked/resumable, SHA-256 verified)
  3. POST /api/v2/sync/commit  -> atomic apply into workspace with automatic rollback on failure
"""
import hashlib
import json
import os
import pathlib
import re
import shutil
import threading
import time
import uuid

from gpu_mcp.config import atomic_write_json
from gpu_mcp.workspace import DENY_PARTS, clean_relative, safe_inside, sha256_file

SHA256_RE = re.compile(r'^[a-f0-9]{64}$')
MAX_FILE_BYTES = 512 * 1024 * 1024  # 512 MiB per file
MAX_MANIFEST_FILES = 50_000


class SyncManager:
    """Content-addressed blob store and transactional workspace synchronizer."""

    def __init__(self, data_dir, workspaces, scheduler):
        self.root = pathlib.Path(data_dir) / 'sync'
        self.blobs_dir = self.root / 'blobs'
        self.plans_dir = self.root / 'plans'
        self.backups_dir = self.root / 'backups'
        for d in (self.blobs_dir, self.plans_dir, self.backups_dir):
            d.mkdir(parents=True, exist_ok=True)
        self.workspaces = workspaces
        self.scheduler = scheduler
        self.lock = threading.RLock()
        self.plans = {}
        self._load_recent_plans()

    def _load_recent_plans(self):
        cutoff = time.time() - 86400
        for p in self.plans_dir.glob('*.json'):
            try:
                data = json.loads(p.read_text(encoding='utf-8'))
                if data.get('created_at', 0) >= cutoff and data.get('status') == 'planned':
                    self.plans[data['id']] = data
                elif data.get('created_at', 0) < cutoff:
                    p.unlink(missing_ok=True)
            except (OSError, ValueError, KeyError):
                pass

    def _blob_path(self, sha):
        if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
            raise ValueError('Blob hash must be 64 lowercase hex characters.')
        # Two-char fanout directory keeps blob directories fast on Windows NTFS.
        sub = self.blobs_dir / sha[:2]
        sub.mkdir(parents=True, exist_ok=True)
        return sub / sha

    def has_blob(self, sha, expected_size=None):
        p = self._blob_path(sha)
        if not p.is_file():
            return False
        if expected_size is not None and p.stat().st_size != expected_size:
            return False
        # Refresh mtime on cache hit so prune_old_blobs never deletes actively reused blobs.
        try:
            os.utime(p, None)
        except OSError:
            pass
        return True

    def create_plan(self, workspace_id, files, *, delete_missing=False, peer=None):
        if not isinstance(files, list) or len(files) > MAX_MANIFEST_FILES:
            raise ValueError(f'Provide 0 to {MAX_MANIFEST_FILES} manifest entries.')
        if type(delete_missing) is not bool:
            raise ValueError('delete_missing must be boolean.')
        ws, root = self.workspaces.ensure(workspace_id, peer=peer)
        if ws.get('read_only'):
            raise ValueError(f'Workspace "{ws["id"]}" is read-only.')
        wid = ws['id']
        peer_ns = ws['peer_id']

        manifest = []
        seen = set()
        missing_blobs = {}  # sha -> bytes
        stats = {'same': 0, 'add': 0, 'update': 0, 'delete': 0}

        for item in files:
            if not isinstance(item, dict):
                raise ValueError('Manifest entry must be an object {path, sha256, bytes}.')
            rel = clean_relative(item.get('path'))
            sha = str(item.get('sha256') or '').lower()
            size = item.get('bytes')
            if not SHA256_RE.fullmatch(sha):
                raise ValueError(f'Invalid sha256 for {rel}.')
            if type(size) is not int or not (0 <= size <= MAX_FILE_BYTES):
                raise ValueError(f'Invalid byte size for {rel}.')
            key = rel.casefold()
            if key in seen:
                raise ValueError(f'Duplicate path in manifest: {rel}')
            seen.add(key)

            target = safe_inside(root, rel)
            if target.exists() and not target.is_file() and not delete_missing:
                raise ValueError(f'Destination path is not a file: {rel}')
            current = sha256_file(target)
            if current == sha:
                action = 'same'
                stats['same'] += 1
            elif current is None:
                action = 'add'
                stats['add'] += 1
            else:
                action = 'update'
                stats['update'] += 1

            if action != 'same':
                if not self.has_blob(sha, size):
                    missing_blobs[sha] = size
            manifest.append({'path': rel, 'sha256': sha, 'bytes': size, 'action': action})

        deletes = []
        if delete_missing:
            for current_dir, dirs, fnames in os.walk(root, followlinks=False):
                cur = pathlib.Path(current_dir)
                dirs[:] = [
                    d for d in sorted(dirs)
                    if d.lower() not in DENY_PARTS
                    and not (cur / d).is_symlink()
                    and not (getattr((cur / d).lstat(), 'st_file_attributes', 0) & 0x400)
                ]
                for fname in sorted(fnames):
                    fp = cur / fname
                    rel = fp.relative_to(root).as_posix()
                    try:
                        safe_inside(root, rel)
                    except ValueError:
                        continue
                    if rel.casefold() not in seen:
                        deletes.append(rel)
            stats['delete'] = len(deletes)

        plan_id = uuid.uuid4().hex
        plan = {
            'id': plan_id,
            'workspace_id': wid,
            'peer_id': peer_ns,
            'created_at': time.time(),
            'status': 'planned',
            'delete_missing': delete_missing,
            'files': manifest,
            'deletes': deletes,
            'missing_blobs': missing_blobs,
            'stats': stats,
        }
        with self.lock:
            self.plans[plan_id] = plan
            atomic_write_json(self.plans_dir / f'{plan_id}.json', plan)
        return {
            'plan_id': plan_id,
            'workspace_id': wid,
            'missing_blobs': sorted(missing_blobs.keys()),
            'stats': stats,
        }

    def put_blob(self, sha, rfile, content_length, *, offset=0, total_size=None, peer=None, plan_id=None):
        """Stream raw binary data into CAS blob storage with peer-scoped plan verification."""
        sha = sha.lower()
        target = self._blob_path(sha)
        if type(content_length) is not int or not (0 <= content_length <= MAX_FILE_BYTES):
            raise ValueError('Invalid Content-Length for blob upload.')
        if type(offset) is not int or offset < 0:
            raise ValueError('Invalid chunk offset.')
        total = content_length if total_size is None else total_size
        if type(total) is not int or not (0 <= total <= MAX_FILE_BYTES) or offset + content_length > total:
            raise ValueError('Invalid total size or chunk range.')

        peer_ns = self.workspaces._peer_ns(peer)
        with self.lock:
            expected_size = None
            if plan_id:
                p = self.plans.get(plan_id)
                if p and p.get('status') == 'planned' and p.get('peer_id') == peer_ns and sha in p.get('missing_blobs', {}):
                    expected_size = p['missing_blobs'][sha]
            else:
                for p in self.plans.values():
                    if (p.get('status') == 'planned'
                            and p.get('peer_id') == peer_ns
                            and p.get('missing_blobs', {}).get(sha) == total):
                        expected_size = total
                        break
        if expected_size is None:
            raise ValueError('Blob hash/size is not requested by any active sync plan for this peer.')
        if total != expected_size:
            raise ValueError('Blob total size does not match sync plan manifest.')

        with self.scheduler.operation(('blob', peer_ns, sha), busy_timeout=60):
            if target.is_file() and target.stat().st_size == expected_size:
                remaining = content_length
                while remaining > 0:
                    chunk = rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                try:
                    os.utime(target, None)
                except OSError:
                    pass
                return {'sha256': sha, 'offset': expected_size, 'complete': True}

            part = target.with_name(f'{sha}.{peer_ns}.part')
            current = part.stat().st_size if part.is_file() else 0
            if offset == 0 and current > 0:
                part.unlink(missing_ok=True)
                current = 0
            if offset != current:
                return {'sha256': sha, 'offset': current, 'complete': False}

            remaining = content_length
            mode = 'ab' if offset > 0 else 'wb'
            with part.open(mode) as out:
                while remaining > 0:
                    chunk = rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError('Upload stream truncated before Content-Length.')
                    out.write(chunk)
                    remaining -= len(chunk)
                out.flush()

            current = part.stat().st_size
            if current == total:
                actual = sha256_file(part)
                if actual != sha:
                    part.unlink(missing_ok=True)
                    raise ValueError('Uploaded blob SHA-256 mismatch; resend the blob.')
                os.replace(part, target)
                return {'sha256': sha, 'offset': current, 'complete': True}
            return {'sha256': sha, 'offset': current, 'complete': False}

    def commit_plan(self, plan_id, *, peer=None):
        with self.lock:
            plan = self.plans.get(plan_id)
            if not plan:
                raise ValueError('Unknown or expired sync plan.')
            if plan['status'] == 'applied':
                return {'plan_id': plan_id, 'status': 'applied', 'stats': plan['stats']}
            if plan['status'] != 'planned':
                raise ValueError(f'Sync plan cannot be committed (status={plan["status"]}).')

        ws, root = self.workspaces.ensure(plan['workspace_id'], peer=peer)
        if ws.get('read_only'):
            raise ValueError(f'Workspace "{ws["id"]}" is read-only.')
        if plan.get('peer_id') and plan['peer_id'] != ws['peer_id']:
            raise ValueError('Sync plan belongs to a different peer.')
        with self.scheduler.operation(root, busy_timeout=15):
            if self.scheduler.occupied(root, include_operation=False):
                raise ValueError('Close or pause the active project editor before committing file sync.')

            changed = [f for f in plan['files'] if f['action'] != 'same']
            missing = []
            for f in changed:
                blob = self._blob_path(f['sha256'])
                if not blob.is_file() or blob.stat().st_size != f['bytes']:
                    missing.append(f['sha256'])
            if missing:
                raise ValueError(f'Cannot commit: {len(missing)} blob(s) have not finished uploading.')

            backup_root = self.backups_dir / plan_id
            del_backup_root = backup_root / 'deletes'
            wrt_backup_root = backup_root / 'writes'
            applied_writes = []
            applied_deletes = []
            try:
                # Execute deletes BEFORE writes so replacing a file with a directory of the same name succeeds.
                for rel in plan.get('deletes') or []:
                    target = safe_inside(root, rel)
                    if target.is_file():
                        saved = del_backup_root / rel
                        saved.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(target, saved)
                        target.unlink()
                        applied_deletes.append((target, saved))
                        # Prune empty parent folders inside workspace root.
                        cur_parent = target.parent
                        while cur_parent != root and cur_parent.is_dir():
                            try:
                                cur_parent.rmdir()
                            except OSError:
                                break
                            cur_parent = cur_parent.parent

                for f in changed:
                    target = safe_inside(root, f['path'])
                    if target.exists() and not target.is_file():
                        raise ValueError(f'Destination is not a file: {f["path"]}')
                    target.parent.mkdir(parents=True, exist_ok=True)
                    saved = None
                    if target.exists():
                        saved = wrt_backup_root / f['path']
                        saved.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(target, saved)
                    tmp = target.with_name('.' + target.name + '.' + plan_id[:8] + '.part')
                    try:
                        shutil.copyfile(self._blob_path(f['sha256']), tmp)
                        os.replace(tmp, target)
                    finally:
                        tmp.unlink(missing_ok=True)
                    applied_writes.append((target, saved))
            except Exception as exc:
                for target, saved in reversed(applied_writes):
                    if saved is not None and saved.exists():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(saved, target)
                    elif target.exists():
                        target.unlink(missing_ok=True)
                for target, saved in reversed(applied_deletes):
                    if saved.exists():
                        target.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(saved, target)
                raise ValueError(f'Sync commit failed and rolled back cleanly: {exc}') from None
            finally:
                if backup_root.exists():
                    shutil.rmtree(backup_root, ignore_errors=True)

            with self.lock:
                plan['status'] = 'applied'
                plan['applied_at'] = time.time()
                atomic_write_json(self.plans_dir / f'{plan_id}.json', plan)
            return {
                'plan_id': plan_id,
                'workspace_id': plan['workspace_id'],
                'status': 'applied',
                'stats': plan['stats'],
            }

    def prune_old_blobs(self, max_age_seconds=7 * 86400):
        cutoff = time.time() - max_age_seconds
        with self.lock:
            active_hashes = set()
            for p in self.plans.values():
                if p.get('status') == 'planned':
                    for f in p.get('files', []):
                        if f.get('sha256'):
                            active_hashes.add(f['sha256'])
        for p in self.blobs_dir.rglob('*'):
            if p.is_file():
                stem = p.name.split('.', 1)[0]
                if stem in active_hashes:
                    continue
                try:
                    if p.stat().st_mtime < cutoff:
                        p.unlink(missing_ok=True)
                except OSError:
                    pass
