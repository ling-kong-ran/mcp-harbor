"""Standard MCP server for verified parallel/SFTP downloads through MCP Harbor."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import posixpath
import sys
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
GATEWAY_DIR = HERE.parent
DEPLOY_DIR = GATEWAY_DIR.parent / 'deploy'
GPU_PLUGIN_DIR = GATEWAY_DIR.parent / 'local-gpu-bridge/plugin'
for p in (str(HERE), str(DEPLOY_DIR), str(GPU_PLUGIN_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import mcp_stdio as mcp


STR = {'type': 'string'}
INT = {'type': 'integer'}

TOOLS = [
    mcp.tool_def('list_downloads', {'limit': INT}, [], readonly=True),
    mcp.tool_def('start_download', {'source_path': STR, 'target_name': STR}, ['source_path'], readonly=False),
    mcp.tool_def('download_action', {'job_id': STR, 'action': {'type': 'string', 'enum': ['pause', 'resume', 'retry', 'cancel']}},
                 ['job_id', 'action'], readonly=False),
    mcp.tool_def('pause_all_downloads', {}, [], readonly=False),
    mcp.tool_def('browse_remote_files', {'directory': STR, 'limit': INT}, [], readonly=True),
]


def safe_remote_path(value):
    if not isinstance(value, str) or not value.startswith('/') or '\x00' in value or '\\' in value:
        raise ValueError('Use an absolute POSIX remote path.')
    norm = posixpath.normpath(value)
    if not norm.startswith('/'):
        raise ValueError('Use an absolute POSIX remote path.')
    return norm


class DownloadsRuntime:
    def __init__(self, config_path):
        self.config_path = Path(config_path)
        self.jobs_path = self.config_path.with_name('downloads-jobs.json')
        self.lock = threading.RLock()
        self.cancel_flags = {}
        self.config = self._load_config()
        self.jobs = self._load_jobs()

    def _load_config(self):
        if self.config_path.is_file():
            try:
                return json.loads(self.config_path.read_text(encoding='utf-8-sig'))
            except ValueError:
                pass
        return {
            'download_dir': str(Path.home() / 'Downloads' / 'Harbor'),
            'ssh_peer': '',
            'ssh_port': 22,
            'ssh_user': 'workspace',
            'ssh_key': '',
            'ssh_fingerprint': '',
        }

    def _load_jobs(self):
        if self.jobs_path.is_file():
            try:
                data = json.loads(self.jobs_path.read_text(encoding='utf-8-sig'))
                if isinstance(data, dict):
                    for job in data.values():
                        if job.get('status') in ('queued', 'downloading'):
                            job['status'] = 'paused'
                    return data
            except ValueError:
                pass
        return {}

    def _save_jobs(self):
        self.jobs_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.jobs_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.jobs, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(tmp, self.jobs_path)

    def _connect_sftp(self):
        self.config = self._load_config()
        peer = (self.config.get('ssh_peer') or '').strip()
        fp = (self.config.get('ssh_fingerprint') or '').strip()
        if not peer or not fp:
            raise ValueError('Configure a verified Tailscale SSH peer and fingerprint in Harbor first.')
        import tailnet
        from transport import SSH
        tailnet.address(peer)
        plan = {'host': peer, 'ssh_port': int(self.config.get('ssh_port') or 22),
                'ssh_user': self.config.get('ssh_user') or 'workspace'}
        conn = SSH(plan, fp, key_file=self.config.get('ssh_key') or None)
        return conn, conn.client.open_sftp()

    def _run_download(self, job_id):
        flag = self.cancel_flags.setdefault(job_id, threading.Event())
        conn = None
        sftp = None
        try:
            with self.lock:
                job = self.jobs[job_id]
                job['status'] = 'downloading'
                job['error'] = ''
                self._save_jobs()
            conn, sftp = self._connect_sftp()
            stat_info = sftp.stat(job['source_path'])
            total = int(stat_info.st_size)
            out_dir = Path(self.config.get('download_dir') or (Path.home() / 'Downloads' / 'Harbor'))
            out_dir.mkdir(parents=True, exist_ok=True)
            dest = out_dir / job['target_name']
            part = dest.with_suffix(dest.suffix + '.part')
            hasher = hashlib.sha256()
            done = 0
            with sftp.open(job['source_path'], 'rb') as src, part.open('wb') as dst:
                while True:
                    if flag.is_set():
                        with self.lock:
                            if self.jobs[job_id]['status'] == 'downloading':
                                self.jobs[job_id]['status'] = 'paused'
                                self._save_jobs()
                        return
                    chunk = src.read(256 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
                    hasher.update(chunk)
                    done += len(chunk)
                    with self.lock:
                        j = self.jobs[job_id]
                        j['bytes'] = done
                        j['size'] = total
                        j['progress'] = round(100 * done / total, 1) if total > 0 else 100
                        j['updated_at'] = time.time()
            os.replace(part, dest)
            with self.lock:
                j = self.jobs[job_id]
                j['status'] = 'completed'
                j['bytes'] = done
                j['size'] = total
                j['progress'] = 100
                j['sha256'] = hasher.hexdigest()
                j['updated_at'] = time.time()
                self._save_jobs()
        except Exception as exc:
            with self.lock:
                j = self.jobs.get(job_id)
                if j and j.get('status') not in ('paused', 'cancelled'):
                    j['status'] = 'failed'
                    j['error'] = str(exc)[:300]
                    j['updated_at'] = time.time()
                    self._save_jobs()
        finally:
            if sftp:
                try:
                    sftp.close()
                except Exception:
                    pass
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    def _public(self, j):
        return {
            'id': j['id'],
            'name': j['target_name'],
            'source_path': j['source_path'],
            'status': j['status'],
            'bytes': j.get('bytes', 0),
            'size': j.get('size', 0),
            'progress': j.get('progress', 0),
            'sha256': j.get('sha256', ''),
            'error': j.get('error', ''),
        }

    def dispatch(self, name, args):
        if name == 'list_downloads':
            limit = max(1, min(100, int(args.get('limit') or 50)))
            with self.lock:
                ordered = sorted(self.jobs.values(), key=lambda x: x.get('created_at', 0), reverse=True)[:limit]
                rows = [self._public(j) for j in ordered]
            return {'status': 'ok', 'count': len(rows), 'jobs': rows}
        if name == 'start_download':
            src = safe_remote_path(args['source_path'])
            raw_name = args.get('target_name') or posixpath.basename(src)
            safe_name = Path(raw_name).name
            if not safe_name or safe_name in ('.', '..'):
                raise ValueError('Invalid target filename.')
            jid = uuid.uuid4().hex
            job = {
                'id': jid,
                'source_path': src,
                'target_name': safe_name,
                'status': 'queued',
                'bytes': 0,
                'size': 0,
                'progress': 0,
                'sha256': '',
                'error': '',
                'created_at': time.time(),
                'updated_at': time.time(),
            }
            with self.lock:
                self.jobs[jid] = job
                self.cancel_flags[jid] = threading.Event()
                self._save_jobs()
            threading.Thread(target=self._run_download, args=(jid,), daemon=True).start()
            return {'status': 'queued', 'job_id': jid, 'name': safe_name}
        if name == 'download_action':
            jid = args['job_id']
            act = args['action']
            with self.lock:
                job = self.jobs.get(jid)
                if not job:
                    raise ValueError('Unknown download job.')
                if act in ('pause', 'cancel'):
                    self.cancel_flags.setdefault(jid, threading.Event()).set()
                    job['status'] = 'paused' if act == 'pause' else 'cancelled'
                    self._save_jobs()
                    return {'status': job['status'], 'job_id': jid}
                if act in ('resume', 'retry'):
                    self.cancel_flags[jid] = threading.Event()
                    job['status'] = 'queued'
                    job['error'] = ''
                    self._save_jobs()
            threading.Thread(target=self._run_download, args=(jid,), daemon=True).start()
            return {'status': 'queued', 'job_id': jid}
        if name == 'pause_all_downloads':
            count = 0
            with self.lock:
                for jid, job in self.jobs.items():
                    if job.get('status') in ('queued', 'downloading'):
                        self.cancel_flags.setdefault(jid, threading.Event()).set()
                        job['status'] = 'paused'
                        count += 1
                self._save_jobs()
            return {'status': 'ok', 'count': count}
        if name == 'browse_remote_files':
            directory = safe_remote_path(args.get('directory') or '/')
            limit = max(1, min(200, int(args.get('limit') or 100)))
            conn, sftp = self._connect_sftp()
            try:
                entries = []
                for attr in sorted(sftp.listdir_attr(directory), key=lambda a: a.filename)[:limit]:
                    entries.append({
                        'name': attr.filename,
                        'size': int(attr.st_size or 0),
                        'is_dir': bool((attr.st_mode or 0) & 0o040000),
                    })
                return {'status': 'ok', 'directory': directory, 'count': len(entries), 'entries': entries}
            finally:
                sftp.close()
                conn.close()
        raise ValueError('Unknown tool: ' + name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', default=str(Path.home() / '.private-mcp/services/downloads.json'))
    args = parser.parse_args()
    runtime = DownloadsRuntime(args.config)
    mcp.serve('harbor-downloads', '1.0.0', TOOLS, runtime.dispatch)


if __name__ == '__main__':
    main()
