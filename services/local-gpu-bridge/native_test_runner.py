"""In-process bootstrap executed inside the firewall-blocked python-local-gpu.exe."""
import json
import os
import pathlib
import site
import sys


def main():
    if len(sys.argv) < 2:
        sys.stderr.write('Missing test specification file.\n')
        return 2
    spec = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))

    # Strip any proxy variables so nothing tries to dial local or external proxies.
    for key in list(os.environ):
        upper = key.upper()
        if upper in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'FTP_PROXY'):
            os.environ.pop(key, None)

    work_dir = spec['work_dir']
    os.chdir(work_dir)
    if work_dir not in sys.path:
        sys.path.insert(0, work_dir)
    project_root = spec.get('project_root')
    if project_root and project_root not in sys.path:
        sys.path.insert(0, project_root)

    site_packages = spec.get('site_packages')
    if site_packages and pathlib.Path(site_packages).is_dir():
        site.addsitedir(site_packages)
    venv_root = spec.get('venv_root')
    if venv_root:
        sys.prefix = venv_root
        sys.exec_prefix = venv_root

    try:
        import pytest
    except ImportError as exc:
        sys.stderr.write(f'pytest is not installed in the configured test environment: {exc}\n')
        return 3

    counts = {'passed': 0, 'failed': 0, 'errors': 0, 'skipped': 0, 'xfailed': 0}
    failed_tests = []

    class CollectorPlugin:
        def pytest_runtest_logreport(self, report):
            if report.when == 'call':
                if report.passed:
                    counts['passed'] += 1
                elif report.failed:
                    counts['failed'] += 1
                    if len(failed_tests) < 50:
                        failed_tests.append(report.nodeid)
                elif report.skipped:
                    if getattr(report, 'wasxfail', None):
                        counts['xfailed'] += 1
                    else:
                        counts['skipped'] += 1
            elif report.when in ('setup', 'teardown') and report.failed:
                counts['errors'] += 1
                if len(failed_tests) < 50:
                    failed_tests.append(f'{report.nodeid} ({report.when})')
            elif report.when == 'setup' and report.skipped:
                if getattr(report, 'wasxfail', None):
                    counts['xfailed'] += 1
                else:
                    counts['skipped'] += 1

    code = int(pytest.main(spec.get('pytest_args', []), plugins=[CollectorPlugin()]))
    report_path = pathlib.Path(spec['report_file'])
    report_path.write_text(json.dumps({**counts, 'failed_tests': failed_tests, 'exit_code': code}, ensure_ascii=False), encoding='utf-8')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
