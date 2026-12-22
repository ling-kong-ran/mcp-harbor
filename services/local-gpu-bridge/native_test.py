"""Generic offline Python test runner (venv-aware, fail-closed firewall + Job Object)."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import time

from native_control import inside, clean_relative, private_result, private_text
from remote_privacy import remote_json

ISOLATED_PYTHON_NAME = 'python-local-gpu.exe'
NODE_ID_RE = re.compile(r'^[A-Za-z0-9_.\[\] ,:\-/=]{1,200}$')
EXPR_RE = re.compile(r'^[A-Za-z0-9_ .()\-]{1,160}$')


def _parse_pyvenv_cfg(cfg_path):
    info = {}
    for raw in cfg_path.read_text(encoding='utf-8-sig').splitlines():
        if '=' not in raw:
            continue
        k, v = raw.split('=', 1)
        info[k.strip().lower()] = v.strip()
    return info


def resolve_test_python(configured_path):
    """Resolve a configured venv/python path to the real base python-local-gpu.exe.

    Windows venv launchers (Scripts/python.exe) re-exec the base interpreter in
    pyvenv.cfg's `home`. Firewall rules must apply to the actual executed image,
    so we always run a dedicated `python-local-gpu.exe` copy inside `home` and
    attach the venv's site-packages in-process via native_test_runner.py.
    """
    if not isinstance(configured_path, str) or not configured_path.strip():
        raise ValueError('Project test Python path is not configured.')
    target = pathlib.Path(configured_path.strip())
    if not target.is_absolute():
        raise ValueError('Test Python path must be an absolute local path.')

    venv_root = None
    if target.is_dir() and (target / 'pyvenv.cfg').is_file():
        venv_root = target.resolve()
    elif (target.parent / 'pyvenv.cfg').is_file():
        venv_root = target.parent.resolve()
    elif (target.parent.parent / 'pyvenv.cfg').is_file():
        venv_root = target.parent.parent.resolve()

    if venv_root is not None:
        cfg = _parse_pyvenv_cfg(venv_root / 'pyvenv.cfg')
        home = cfg.get('home')
        if not home:
            raise ValueError('Virtual environment pyvenv.cfg is missing base home.')
        base_dir = pathlib.Path(home).resolve()
        source_exe = base_dir / 'python.exe'
        isolated_exe = base_dir / ISOLATED_PYTHON_NAME
        site_packages = venv_root / 'Lib' / 'site-packages'
        if not site_packages.is_dir():
            # POSIX-style layout fallback
            candidates = list((venv_root / 'lib').glob('python*/site-packages')) if (venv_root / 'lib').is_dir() else []
            site_packages = candidates[0] if candidates else site_packages
        return {
            'source_exe': source_exe,
            'isolated_exe': isolated_exe,
            'base_dir': base_dir,
            'venv_root': venv_root,
            'site_packages': site_packages,
        }

    resolved = target.resolve()
    if resolved.name.lower() == ISOLATED_PYTHON_NAME:
        base_dir = resolved.parent
        source_exe = base_dir / 'python.exe'
        isolated_exe = resolved
    else:
        base_dir = resolved.parent
        source_exe = resolved
        isolated_exe = base_dir / ISOLATED_PYTHON_NAME
    return {
        'source_exe': source_exe,
        'isolated_exe': isolated_exe,
        'base_dir': base_dir,
        'venv_root': None,
        'site_packages': None,
    }


def ensure_isolated_python_copy(configured_path):
    """Create or refresh the dedicated python-local-gpu.exe copy next to base python.exe."""
    info = resolve_test_python(configured_path)
    src = info['source_exe']
    dst = info['isolated_exe']
    if not src.is_file():
        raise ValueError('Base Python executable is missing.')
    need_copy = not dst.is_file()
    if not need_copy:
        try:
            need_copy = src.stat().st_size != dst.stat().st_size or (
                hashlib.sha256(src.read_bytes()).hexdigest() != hashlib.sha256(dst.read_bytes()).hexdigest()
            )
        except OSError:
            need_copy = True
    if need_copy:
        tmp = dst.with_name(dst.name + '.tmp')
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)
    return info


def project_test_python(config_native, project):
    value = (project or {}).get('test_python') or (config_native or {}).get('default_test_python') or ''
    return str(value).strip()


def validate_test_args(project, root, args, allow_missing=False):
    allowed = {'paths', 'subdir', 'keyword', 'markers', 'maxfail', 'timeout_seconds', 'verbose'}
    if not isinstance(args, dict) or set(args) - allowed:
        raise ValueError('Unexpected test runner arguments.')
    subdir = args.get('subdir')
    if subdir is None:
        subdir = project.get('test_subdir', '')
    if subdir:
        if not isinstance(subdir, str):
            raise ValueError('subdir must be a string.')
        work_dir = inside(root, clean_relative(subdir))
        if not allow_missing and not work_dir.is_dir():
            raise ValueError('Configured test subdirectory does not exist.')
    else:
        work_dir = root

    paths = args.get('paths')
    if paths is not None:
        if not isinstance(paths, list) or len(paths) > 32:
            raise ValueError('Provide at most 32 relative test paths.')
        for item in paths:
            if not isinstance(item, str) or not item or len(item) > 500:
                raise ValueError('Invalid test path.')
            file_part, *node_parts = item.split('::')
            target = inside(work_dir, clean_relative(file_part))
            if not allow_missing and not target.exists():
                raise ValueError('Test path does not exist: ' + file_part)
            for np in node_parts:
                if not np or not NODE_ID_RE.fullmatch(np):
                    raise ValueError('Invalid pytest node selector.')

    for field in ('keyword', 'markers'):
        val = args.get(field)
        if val is not None:
            if not isinstance(val, str) or (val and not EXPR_RE.fullmatch(val)):
                raise ValueError(f'Invalid {field} filter expression.')

    maxfail = args.get('maxfail', 10)
    if type(maxfail) is not int or not 1 <= maxfail <= 100:
        raise ValueError('maxfail must be an integer between 1 and 100.')

    timeout = args.get('timeout_seconds', 300)
    if type(timeout) is not int or not 10 <= timeout <= 1800:
        raise ValueError('timeout_seconds must be an integer between 10 and 1800.')

    if 'verbose' in args and type(args['verbose']) is not bool:
        raise ValueError('verbose must be a boolean.')


def run_offline_pytest(control, job, project, root, output_dir):
    args = job['arguments']
    validate_test_args(project, root, args, allow_missing=False)
    py_path = project_test_python(control.config.get('native', {}), project)
    info = resolve_test_python(py_path)
    isolated_exe = info['isolated_exe']
    if not isolated_exe.is_file():
        raise ValueError('Isolated test Python executable is missing. Run local network privacy setup first.')

    # Fail closed: require active Windows Firewall strict outbound block on isolated_exe.
    control.guard.require('test-' + project['id'])

    subdir = args.get('subdir')
    if subdir is None:
        subdir = project.get('test_subdir', '')
    work_dir = inside(root, clean_relative(subdir)) if subdir else root

    run_dir = control.root / 'runs' / job['id']
    sandbox_home = run_dir / 'home'
    sandbox_tmp = run_dir / 'tmp'
    sandbox_home.mkdir(parents=True, exist_ok=True)
    sandbox_tmp.mkdir(parents=True, exist_ok=True)

    spec_file = run_dir / 'test-spec.json'
    report_file = run_dir / 'test-report.json'
    log_file = run_dir / 'pytest.log'

    pytest_args = [
        '--maxfail=' + str(args.get('maxfail', 10)),
        '--tb=short',
        '-p', 'no:cacheprovider',
    ]
    if args.get('verbose'):
        pytest_args.append('-vv')
    else:
        pytest_args.append('-q')
    if args.get('keyword'):
        pytest_args.extend(['-k', args['keyword']])
    if args.get('markers'):
        pytest_args.extend(['-m', args['markers']])
    for p in (args.get('paths') or []):
        pytest_args.append(p)

    spec = {
        'work_dir': str(work_dir),
        'project_root': str(root),
        'venv_root': str(info['venv_root']) if info['venv_root'] else '',
        'site_packages': str(info['site_packages']) if info['site_packages'] else '',
        'report_file': str(report_file),
        'pytest_args': pytest_args,
    }
    spec_file.write_text(json.dumps(spec, ensure_ascii=False), encoding='utf-8')

    runner_script = pathlib.Path(__file__).resolve().parent / 'native_test_runner.py'
    env = {
        'HOME': str(sandbox_home),
        'USERPROFILE': str(sandbox_home),
        'APPDATA': str(sandbox_home / 'AppData' / 'Roaming'),
        'LOCALAPPDATA': str(sandbox_home / 'AppData' / 'Local'),
        'TEMP': str(sandbox_tmp),
        'TMP': str(sandbox_tmp),
        'XDG_CACHE_HOME': str(sandbox_tmp / 'cache'),
        'XDG_CONFIG_HOME': str(sandbox_home / 'config'),
        'TZ': 'UTC',
        'PYTHONUTF8': '1',
        'PYTHONDONTWRITEBYTECODE': '1',
        'PYTHONNOUSERSITE': '1',
        'PYTEST_DISABLE_PLUGIN_AUTOLOAD': '0',
        'PATH': str(info['base_dir']),
    }
    if info['venv_root']:
        env['VIRTUAL_ENV'] = str(info['venv_root'])
        env['PATH'] = str(info['venv_root'] / 'Scripts') + os.pathsep + env['PATH']

    started = time.monotonic()
    # ActiveProcessLimit=1: prevents test code from spawning curl/powershell/git/normal python.
    process = control.process_factory(
        [str(isolated_exe), '-I', str(runner_script), str(spec_file)],
        work_dir,
        log_file,
        env=env,
        process_limit=1,
    )
    with control.lock:
        if job.get('status') == 'cancelled':
            process.stop()
            process.close()
            return
        control.test_processes[job['id']] = process
    timeout = args.get('timeout_seconds', 300)
    timed_out = False
    try:
        exit_code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.stop()
        exit_code = -1
    finally:
        with control.lock:
            control.test_processes.pop(job['id'], None)
        process.close()
    if job.get('status') == 'cancelled':
        return
    duration = round(time.monotonic() - started, 2)

    raw_output = ''
    if log_file.is_file():
        try:
            raw_output = log_file.read_text(encoding='utf-8', errors='replace')
        except OSError:
            raw_output = ''

    report = {}
    if report_file.is_file():
        try:
            report = json.loads(report_file.read_text(encoding='utf-8'))
        except (ValueError, OSError):
            report = {}

    # Redact output and save bounded copy as artifact if non-empty.
    redacted_output = private_text(raw_output)
    if len(redacted_output) > 14000:
        tail = redacted_output[-14000:]
        summary_text = '[earlier test output truncated]\n' + tail
    else:
        summary_text = redacted_output

    summary = {
        'exit_code': int(exit_code),
        'timed_out': timed_out,
        'duration_seconds': duration,
        'passed': int(report.get('passed', 0)),
        'failed': int(report.get('failed', 0)),
        'errors': int(report.get('errors', 0)),
        'skipped': int(report.get('skipped', 0)),
        'xfailed': int(report.get('xfailed', 0)),
        'failed_tests': list(report.get('failed_tests', []))[:50],
        'output_tail': summary_text,
        'isolated': True,
        'single_process': True,
    }
    if redacted_output:
        art_name = job['id'] + '-output-0.json'
        art_file = output_dir / art_name
        art_payload = private_result(remote_json({
            'exit_code': int(exit_code),
            'timed_out': timed_out,
            'duration_seconds': duration,
            'counts': {k: summary[k] for k in ('passed', 'failed', 'errors', 'skipped', 'xfailed')},
            'failed_tests': summary['failed_tests'],
            'output': redacted_output[-120000:],
        }))
        art_file.write_text(json.dumps(art_payload, ensure_ascii=False, indent=2), encoding='utf-8')
        job['artifacts'].append({'index': len(job['artifacts']), 'filename': 'test-report.json', 'file': art_name})

    job['result'] = private_result(remote_json(summary))
    if timed_out:
        raise ValueError(f'Offline test run exceeded {timeout}s timeout.')
