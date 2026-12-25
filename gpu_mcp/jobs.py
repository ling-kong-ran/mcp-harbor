"""Peer-isolated async JobStore and content-verified ArtifactStore with event-driven waiting."""
import copy
import hashlib
import json
import logging
import mimetypes
import pathlib
import re
import shutil
import threading
import time
import uuid

from gpu_mcp.config import atomic_write_json
from gpu_mcp.privacy import redact_json, redact_text, strip_image_metadata
from gpu_mcp.workspace import TEXT_SUFFIXES, sha256_file

HEX32_RE = re.compile(r'^[a-f0-9]{32}$')
IMAGE_STRIP_EXTS = frozenset({'.png', '.jpg', '.jpeg', '.webp', '.glb', '.vrm'})


class ArtifactStore:
    """Tracks peer-owned generated outputs (renders, captures, meshes, audio, reports)."""

    def __init__(self, data_dir):
        self.root = pathlib.Path(data_dir) / 'artifacts'
        self.files_dir = self.root / 'files'
        self.meta_dir = self.root / 'meta'
        self.files_dir.mkdir(parents=True, exist_ok=True)
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.records = {}
        self._load()

    def _load(self):
        for p in self.meta_dir.glob('*.json'):
            try:
                rec = json.loads(p.read_text(encoding='utf-8'))
                if HEX32_RE.fullmatch(rec.get('id', '')):
                    rec.setdefault('peer_id', 'local')
                    self.records[rec['id']] = rec
            except (OSError, ValueError):
                pass

    @staticmethod
    def _sanitize_bytes(raw_bytes, suffix, strip_media=True):
        suf = (suffix or '').lower()
        if strip_media and suf in IMAGE_STRIP_EXTS:
            return strip_image_metadata(raw_bytes, suf, max_bytes=128 * 1024 * 1024)
        if suf == '.json':
            try:
                parsed = json.loads(raw_bytes.decode('utf-8-sig'))
                return json.dumps(redact_json(parsed), ensure_ascii=False, indent=2).encode('utf-8')
            except (UnicodeError, ValueError):
                return redact_text(raw_bytes.decode('utf-8', errors='replace')).encode('utf-8')
        if suf in TEXT_SUFFIXES:
            return redact_text(raw_bytes.decode('utf-8', errors='replace')).encode('utf-8')
        return bytes(raw_bytes)

    def register_file(self, src_path, filename, *, peer_id='local', project_id=None, job_id=None, strip_png=True):
        """Sanitize and copy a generated file into the peer-scoped artifact store."""
        src = pathlib.Path(src_path)
        if not src.is_file():
            raise ValueError('Artifact source file is missing.')
        art_id = uuid.uuid4().hex
        safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', pathlib.PurePosixPath(filename).name)[:140] or 'output.bin'
        suffix = pathlib.Path(safe_name).suffix.lower()
        dest = self.files_dir / (art_id + suffix)

        needs_sanitize = (strip_png and suffix in IMAGE_STRIP_EXTS) or suffix in ('.glb', '.vrm') or suffix in TEXT_SUFFIXES or suffix == '.json'
        if needs_sanitize:
            max_sz = 256 * 1024 * 1024 if suffix in ('.glb', '.vrm') else 128 * 1024 * 1024
            if src.stat().st_size > max_sz:
                raise ValueError('Artifact exceeds sanitization size limit.')
            cleaned = self._sanitize_bytes(src.read_bytes(), suffix, strip_media=(strip_png or suffix in ('.glb', '.vrm')))
            dest.write_bytes(cleaned)
        else:
            shutil.copyfile(src, dest)

        digest = sha256_file(dest)
        size = dest.stat().st_size
        mime, _ = mimetypes.guess_type(safe_name)
        record = {
            'id': art_id,
            'peer_id': str(peer_id or 'local'),
            'filename': safe_name,
            'stored_name': dest.name,
            'bytes': size,
            'sha256': digest,
            'mime_type': mime or 'application/octet-stream',
            'project_id': project_id,
            'job_id': job_id,
            'created_at': time.time(),
        }
        with self.lock:
            self.records[art_id] = record
            atomic_write_json(self.meta_dir / f'{art_id}.json', record)
        return self.public(record)

    def register_bytes(self, raw_bytes, filename, *, peer_id='local', project_id=None, job_id=None, strip_png=True):
        art_id = uuid.uuid4().hex
        safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', pathlib.PurePosixPath(filename).name)[:140] or 'output.bin'
        suffix = pathlib.Path(safe_name).suffix.lower()
        dest = self.files_dir / (art_id + suffix)
        data = self._sanitize_bytes(raw_bytes, suffix, strip_media=strip_png)
        dest.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        mime, _ = mimetypes.guess_type(safe_name)
        record = {
            'id': art_id,
            'peer_id': str(peer_id or 'local'),
            'filename': safe_name,
            'stored_name': dest.name,
            'bytes': len(data),
            'sha256': digest,
            'mime_type': mime or 'application/octet-stream',
            'project_id': project_id,
            'job_id': job_id,
            'created_at': time.time(),
        }
        with self.lock:
            self.records[art_id] = record
            atomic_write_json(self.meta_dir / f'{art_id}.json', record)
        return self.public(record)

    @staticmethod
    def public(rec):
        return {
            'artifact_id': rec['id'],
            'filename': rec['filename'],
            'bytes': rec['bytes'],
            'sha256': rec['sha256'],
            'mime_type': rec['mime_type'],
        }

    def get(self, artifact_id, *, peer_id=None, admin=False):
        if not isinstance(artifact_id, str) or not HEX32_RE.fullmatch(artifact_id):
            raise ValueError('Invalid artifact_id.')
        with self.lock:
            rec = self.records.get(artifact_id)
        if not rec:
            raise ValueError(f'Unknown artifact_id: {artifact_id}')
        if not admin and peer_id is not None and rec.get('peer_id') != str(peer_id):
            raise ValueError(f'Unknown artifact_id: {artifact_id}')
        path = self.files_dir / rec['stored_name']
        if not path.is_file():
            raise ValueError('Artifact file is no longer available on disk.')
        return rec, path

    def prune_old(self, max_age_seconds=14 * 86400):
        cutoff = time.time() - max_age_seconds
        with self.lock:
            old_ids = [k for k, v in self.records.items() if v.get('created_at', 0) < cutoff]
            for aid in old_ids:
                rec = self.records.pop(aid)
                (self.files_dir / rec['stored_name']).unlink(missing_ok=True)
                (self.meta_dir / f'{aid}.json').unlink(missing_ok=True)


class JobStore:
    """Peer-isolated persistent job tracker with request_id idempotency and instant Condition wakeup."""

    TERMINAL = frozenset({'succeeded', 'failed', 'cancelled', 'unknown'})
    RETRYABLE = frozenset({'failed', 'cancelled', 'unknown'})

    def __init__(self, data_dir):
        self.root = pathlib.Path(data_dir) / 'jobs'
        self.root.mkdir(parents=True, exist_ok=True)
        self.cond = threading.Condition(threading.RLock())
        self.jobs = {}
        self._cancel_hooks = {}
        self._refresh_hooks = {}
        self._load()

    def _load(self):
        for p in self.root.glob('*.json'):
            try:
                job = json.loads(p.read_text(encoding='utf-8'))
                if not HEX32_RE.fullmatch(job.get('id', '')):
                    continue
                job.setdefault('peer_id', 'local')
                if job.get('status') in ('queued', 'running', 'submitting'):
                    job['status'] = 'unknown'
                    job['message'] = 'Server restarted while job was active; you may retry with the same request_id.'
                    self._persist_locked(job)
                self.jobs[job['id']] = job
            except (OSError, ValueError, KeyError):
                pass

    def _persist_locked(self, job):
        job['updated_at'] = time.time()
        atomic_write_json(self.root / f'{job["id"]}.json', job)

    def _latest_for_request(self, peer_id, request_id, fingerprint):
        matches = [
            j for j in self.jobs.values()
            if j.get('peer_id') == peer_id and j.get('request_id') == request_id
        ]
        if not matches:
            return None
        matches.sort(key=lambda j: (j.get('attempt', 1), j.get('created_at', 0)))
        latest = matches[-1]
        if latest.get('fingerprint') != fingerprint:
            raise ValueError('request_id was already used with different arguments.')
        return latest

    def _require_job_locked(self, job_id, *, peer_id=None, admin=False):
        if not isinstance(job_id, str) or not HEX32_RE.fullmatch(job_id):
            raise ValueError('Invalid job_id.')
        job = self.jobs.get(job_id)
        if not job:
            raise ValueError(f'Unknown job_id: {job_id}')
        if not admin and peer_id is not None and job.get('peer_id') != str(peer_id):
            raise ValueError(f'Unknown job_id: {job_id}')
        return job

    def create(self, *, engine, operation, project_id, arguments, peer_id='local', request_id=None, max_active=16):
        req_id = request_id or uuid.uuid4().hex
        if not isinstance(req_id, str) or not HEX32_RE.fullmatch(req_id):
            raise ValueError('request_id must be a 32-character lowercase hex string.')
        ns = str(peer_id or 'local')
        fp_obj = {
            'peer_id': ns, 'engine': engine, 'operation': operation,
            'project_id': project_id, 'arguments': arguments,
        }
        fingerprint = hashlib.sha256(json.dumps(fp_obj, sort_keys=True, ensure_ascii=False).encode()).hexdigest()

        with self.cond:
            prev = self._latest_for_request(ns, req_id, fingerprint)
            if prev and prev.get('status') not in self.RETRYABLE:
                return prev, False

            active_cnt = sum(1 for j in self.jobs.values() if j.get('status') in ('queued', 'running', 'submitting'))
            if active_cnt >= max_active:
                raise ValueError('Job queue is full; wait for active jobs to complete.')

            job = {
                'id': uuid.uuid4().hex,
                'peer_id': ns,
                'request_id': req_id,
                'fingerprint': fingerprint,
                'engine': engine,
                'operation': operation,
                'project_id': project_id,
                'arguments': copy.deepcopy(arguments),
                'status': 'queued',
                'progress': None,
                'result': None,
                'error': None,
                'artifacts': [],
                'attempt': (prev.get('attempt', 1) + 1) if prev else 1,
                'retry_of': prev['id'] if prev else None,
                'created_at': time.time(),
                'updated_at': time.time(),
            }
            self.jobs[job['id']] = job
            self._persist_locked(job)
            self.cond.notify_all()
            return job, True

    def register_hooks(self, job_id, *, on_cancel=None, on_refresh=None):
        with self.cond:
            if on_cancel:
                self._cancel_hooks[job_id] = on_cancel
            if on_refresh:
                self._refresh_hooks[job_id] = on_refresh

    def is_cancelled(self, job_id):
        with self.cond:
            job = self.jobs.get(job_id)
            return job is None or job.get('status') == 'cancelled'

    def update(self, job_id, **fields):
        with self.cond:
            job = self.jobs.get(job_id)
            if not job:
                return None
            if job.get('status') == 'cancelled' and fields.get('status') in ('running', 'succeeded', 'failed'):
                return job
            job.update(fields)
            self._persist_locked(job)
            if job.get('status') in self.TERMINAL:
                self._cancel_hooks.pop(job_id, None)
                self._refresh_hooks.pop(job_id, None)
            self.cond.notify_all()
            return job

    def get(self, job_id, *, peer_id=None, admin=False, refresh=True):
        hook = None
        with self.cond:
            job = self._require_job_locked(job_id, peer_id=peer_id, admin=admin)
            if refresh and job.get('status') not in self.TERMINAL:
                hook = self._refresh_hooks.get(job_id)
        if hook is not None:
            try:
                hook(job_id)
            except Exception as exc:
                logging.warning('Refresh hook failed for job %s: %s', job_id, exc)
        with self.cond:
            return self.public(self._require_job_locked(job_id, peer_id=peer_id, admin=admin))

    def wait(self, job_id, max_wait_seconds=30, *, peer_id=None, admin=False):
        """Event-driven wait: wakes immediately when job finishes (up to 60s)."""
        if type(max_wait_seconds) is not int or not (1 <= max_wait_seconds <= 60):
            raise ValueError('max_wait_seconds must be an integer between 1 and 60.')
        start = time.monotonic()
        deadline = start + max_wait_seconds

        while True:
            hook = None
            with self.cond:
                job = self._require_job_locked(job_id, peer_id=peer_id, admin=admin)
                if job.get('status') in self.TERMINAL:
                    return {
                        'job': self.public(job),
                        'waiting': False,
                        'waited_seconds': round(time.monotonic() - start, 2),
                    }
                hook = self._refresh_hooks.get(job_id)
            if hook is not None:
                try:
                    hook(job_id)
                except Exception as exc:
                    logging.warning('Refresh hook failed for job %s: %s', job_id, exc)
            with self.cond:
                job = self._require_job_locked(job_id, peer_id=peer_id, admin=admin)
                if job.get('status') in self.TERMINAL:
                    return {
                        'job': self.public(job),
                        'waiting': False,
                        'waited_seconds': round(time.monotonic() - start, 2),
                    }
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return {
                        'job': self.public(job),
                        'waiting': True,
                        'waited_seconds': round(time.monotonic() - start, 2),
                        'next_action': 'Call gpu_job(action="wait") again with the same job_id.',
                    }
                self.cond.wait(timeout=min(2.0 if hook else rem, rem))

    def cancel(self, job_id, *, peer_id=None, admin=False):
        with self.cond:
            job = self._require_job_locked(job_id, peer_id=peer_id, admin=admin)
            if job['status'] in self.TERMINAL:
                return self.public(job)
            hook = self._cancel_hooks.get(job_id)
        if hook is not None:
            hook(job_id)
        with self.cond:
            job = self._require_job_locked(job_id, peer_id=peer_id, admin=admin)
            if job['status'] not in self.TERMINAL:
                job['status'] = 'cancelled'
                self._persist_locked(job)
                self._cancel_hooks.pop(job_id, None)
                self._refresh_hooks.pop(job_id, None)
                self.cond.notify_all()
            return self.public(job)

    def list_recent(self, *, engine=None, project_id=None, peer_id=None, admin=False, limit=30):
        with self.cond:
            items = sorted(self.jobs.values(), key=lambda j: j.get('created_at', 0), reverse=True)
            out = []
            for j in items:
                if not admin and peer_id is not None and j.get('peer_id') != str(peer_id):
                    continue
                if engine and j.get('engine') != engine:
                    continue
                if project_id and j.get('project_id') != project_id:
                    continue
                out.append(self.public(j))
                if len(out) >= limit:
                    break
            return out

    def prune_old(self, max_age_seconds=7 * 86400):
        cutoff = time.time() - max_age_seconds
        with self.cond:
            old_ids = [
                jid for jid, j in self.jobs.items()
                if j.get('status') in self.TERMINAL and j.get('updated_at', 0) < cutoff
            ]
            for jid in old_ids:
                self.jobs.pop(jid, None)
                self._cancel_hooks.pop(jid, None)
                self._refresh_hooks.pop(jid, None)
                (self.root / f'{jid}.json').unlink(missing_ok=True)
            return len(old_ids)

    @staticmethod
    def public(job):
        fields = (
            'id', 'request_id', 'engine', 'operation', 'project_id', 'status',
            'progress', 'result', 'error', 'message', 'artifacts', 'attempt',
            'retry_of', 'created_at', 'updated_at',
        )
        out = {k: copy.deepcopy(job[k]) for k in fields if k in job and job[k] is not None}
        if 'error' in out and isinstance(out['error'], str):
            out['error'] = redact_text(out['error'])[:2000]
        return redact_json(out)
