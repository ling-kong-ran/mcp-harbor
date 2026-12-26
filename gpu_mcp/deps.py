"""Hardened, cross-platform, zero-host-RCE dependency installation for GPU MCP workspaces.

Allows remote agents to install project dependencies cleanly inside the workspace while
keeping the OS kernel sandbox 100% offline and protecting the host against RCE, config
poisoning, arbitrary URL SSRF/IP leaks, and credential/fingerprint exfiltration:

- Python (`pip`, `python -m pip`, `py -3.11 -m venv .venv`, `uv pip`, `uv venv`, `uv sync`):
    * Installs strictly into `<workspace>/.venv` (kernel-protected RO inside sandbox, sanitized
      of host `pyvenv.cfg` `command`/`executable` paths and `activate*` scripts).
    * Executes `pip` via trusted host `base_py -I -S` + trusted host `pip/__pip-runner__.py`
      (NEVER executes `<workspace>/.venv/Scripts/python.exe`, `site.py`, `.pth`, or `.venv`'s pip).
    * Forces `--only-binary=:all:` + `--isolated` / `--no-config` + `UV_PYTHON_DOWNLOADS=never`.
    * Strictly audits requirements files (including nested `-r`, PEP 508 markers, `--hash`),
      `pyproject.toml` (including PEP 735 `[dependency-groups]`), and `uv.lock` (PyPI-only URLs).
- Node.js (`npm`, `pnpm`, `yarn`):
    * Forces `--ignore-scripts`, empty temp user/global npmrc, Corepack network disabled.
    * Resolves Node/Corepack JS directly on Windows and enforces `STRICT_CMD_BAT_RE` on any `.cmd`/`.bat`.
    * Audits `package.json`, `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `pnpm-lock.yaml`,
      and `yarn.lock` strictly against official npm/yarn registries; forbids `.npmrc`, `.yarn*`,
      `*pnpmfile*`, and `pnpm-workspace.yaml`.
- Java / JVM (`mvn`, `gradle fetch`):
    * `mvn`: pinned `org.apache.maven.plugins:maven-dependency-plugin:3.8.1:<goal>` with `-B -N -s <empty> -gs <empty> -Dmaven.repo.local=<ws>/.m2/repository`, RO-protected `.m2`, audited `pom.xml` (no XXE, `<extensions>`, `<pluginRepositories>`, `<modules>`, `<systemPath>`, or non-Maven-Central repos), forbids `.mvn/` configs/extensions.
    * `gradle fetch <g:a:v...>` / `--catalog`: pure-TOML `gradle/libs.versions.toml` + pure HTTPS
      from `https://repo1.maven.org/maven2` (never executes `build.gradle`/`gradlew` on host).
- Rust (`cargo fetch`): strictly `<workspace>/.cargo-cache`, forbids `.cargo/config*` and `.cargo-cache/config*`/`credentials*`, audits `Cargo.toml` (incl. `target.*` & `workspace`) and `Cargo.lock` (crates.io only).
- Go (`go mod download`): strictly `<workspace>/.gomodcache`, `GOWORK=off`, `GOENV=off`, `GOPROXY=https://proxy.golang.org`, forbids `go.work` and escaping/quoted `go.mod` `replace` directives.
- PHP (`composer`): `--no-scripts --no-plugins --no-interaction`, forbids `repositories` and dangerous `config` keys (`vendor-dir`/`bin-dir`), audits `composer.lock` against Packagist/GitHub HTTPS.
- Strictly blocks `gh` (GitHub CLI) and any unapproved managers/URLs/flags.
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
import sys
import tempfile
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from gpu_mcp.fingerprint import get_active_device_profile
from gpu_mcp.privacy import redact_text

try:
    import tomllib
except ImportError:
    tomllib = None

# Strict PEP 508 named package specifier (NO direct URLs `@ https://`, NO `file://`, NO `git+`, NO paths).
PEP508_NAME_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$')
PEP508_SPEC_RE = re.compile(
    r'^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?'
    r'(?:\[[A-Za-z0-9._,-]{1,128}\])?'
    r'(?:\s*(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9._*+!-]+(?:\s*,\s*(?:===|==|!=|<=|>=|~=|<|>)\s*[A-Za-z0-9._*+!-]+)*)?$'
)
PEP508_MARKER_RE = re.compile(r'^[A-Za-z0-9_.\s\'"=!<>()-]{1,256}$')
PY_VER_RE = re.compile(r'^3\.\d{1,2}$')
# Strict npm package name / version specifier (scoped or unscoped, NO URLs/tarballs/file:/git+/github:).
NPM_NAME_RE = re.compile(r'^(?:@[a-z0-9][a-z0-9._-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,127}$')
NPM_SPEC_RE = re.compile(
    r'^(?:@[a-z0-9][a-z0-9._-]{0,63}/)?[a-z0-9][a-z0-9._-]{0,127}'
    r'(?:@[A-Za-z0-9^~][A-Za-z0-9._^~*+-]{0,63})?$'
)
# Strict Go module specifier (`github.com/org/mod@v1.2.3`).
GO_MOD_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{1,200}(?:@[A-Za-z0-9._+-]{1,64})?$')
# Strict Maven/Gradle artifact coordinate (`groupId:artifactId:version[:packaging]`).
MAVEN_COORD_RE = re.compile(
    r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:[A-Za-z0-9][A-Za-z0-9._+-]{0,63}'
    r'(?::(?:jar|pom|war|aar|zip))?$'
)
# Strict PHP Composer package (`vendor/package[:constraint]`).
COMPOSER_NAME_RE = re.compile(r'^[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:[_.-]?[a-z0-9]+)*$')
COMPOSER_SPEC_RE = re.compile(
    r'^[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:[_.-]?[a-z0-9]+)*'
    r'(?::[A-Za-z0-9._^~*+-]{1,48})?$'
)

CMD_META_RE = re.compile(r'[&|;\x00\r\n`$%!]')
STRICT_CMD_BAT_RE = re.compile(r'[&|<>^%!\x00\r\n`$]')
UNSAFE_URL_SCHEME_RE = re.compile(
    r'(?i)(?:^|[\s=@"\'])(?:https?|ftp|file|ssh|git\+https?|git\+ssh|git|svn|hg|bzr|link|portal|patch|directory|github|gitlab|bitbucket):'
)

# Strict official registry HTTPS hostname allowlists (prevents arbitrary host IP leak & DNS-rebinding SSRF).
OFFICIAL_NODE_HOSTS = frozenset({'registry.npmjs.org', 'registry.yarnpkg.com'})
OFFICIAL_MAVEN_HOSTS = frozenset({'repo1.maven.org', 'repo.maven.apache.org', 'dl.google.com'})
OFFICIAL_COMPOSER_HOSTS = frozenset({'repo.packagist.org', 'packagist.org', 'api.github.com', 'codeload.github.com', 'github.com'})
OFFICIAL_PYPI_WHEEL_HOSTS = frozenset({'files.pythonhosted.org'})
OFFICIAL_CARGO_SOURCES = frozenset({
    'registry+https://github.com/rust-lang/crates.io-index',
    'sparse+https://index.crates.io/',
})

ALLOWED_TOOL_UV_KEYS = frozenset({'managed', 'package', 'dev-dependencies', 'environments', 'required-environments'})
ALLOWED_COMPOSER_CONFIG_KEYS = frozenset({'sort-packages', 'optimize-autoloader', 'preferred-install', 'platform'})
FORBIDDEN_NODE_CONFIGS = (
    '.npmrc', '.yarnrc', '.yarnrc.yml', '.yarn',
    'pnpm-workspace.yaml', '.pnpmfile.cjs', 'pnpmfile.cjs',
    '.pnpmfile.js', 'pnpmfile.js', '.pnpmfile.mjs', 'pnpmfile.mjs',
)
FORBIDDEN_PIP_CONFIGS = ('pip.conf', 'pip.ini')
MAVEN_CENTRAL_BASE = 'https://repo1.maven.org/maven2'
PINNED_MAVEN_DEP_PLUGIN = 'org.apache.maven.plugins:maven-dependency-plugin:3.8.1'
MAX_MAVEN_JAR_BYTES = 128 * 1024 * 1024
MAX_LOCKFILE_BYTES = 16 * 1024 * 1024

_TRUSTED_PIP_BOOT = (
    'import os, sys; '
    'vd, vpy, runner = sys.argv[1], sys.argv[2], sys.argv[3]; '
    'vd_abs = os.path.abspath(vd); '
    'vd_norm = os.path.normcase(vd_abs); '
    'pip_root = os.path.normcase(os.path.abspath(os.path.dirname(os.path.dirname(runner)))); '
    'sys.prefix = sys.exec_prefix = vd_abs; '
    'sys.executable = vpy; '
    'sys.argv = [runner] + sys.argv[4:]; '
    'import runpy, sysconfig; '
    'p = sysconfig.get_path("purelib"); '
    'pl = sysconfig.get_path("platlib"); '
    'sc = sysconfig.get_path("scripts"); '
    'assert all(x and os.path.normcase(os.path.abspath(x)).startswith(vd_norm + os.sep) for x in (p, pl, sc)), "sysconfig path escaped workspace .venv"; '
    '_N = type("_N", (), {"find_spec": staticmethod(lambda *a, **k: None), "invalidate_caches": staticmethod(lambda: None)})(); '
    '_blk = {vd_norm}; '
    '[(_blk.add(os.path.normcase(os.path.abspath(sp))), sys.path.append(sp)) for sp in (p, pl) if sp and sp not in sys.path]; '
    '_blk.discard(pip_root); '
    '_is_blk = lambda s: isinstance(s, str) and bool(s) and "\\x00" not in s and ('
    'lambda ns: ns != pip_root and not ns.startswith(pip_root + os.sep) and any(ns == b or ns.startswith(b + os.sep) for b in _blk)'
    ')(os.path.normcase(os.path.abspath(s))); '
    'sys.path_hooks.insert(0, lambda s: _N if _is_blk(s) else (_ for _ in ()).throw(ImportError)); '
    '[sys.path_importer_cache.pop(k, None) for k in list(sys.path_importer_cache) if _is_blk(k)]; '
    'runpy.run_path(runner, run_name="__main__")'
)


def _is_link_or_reparse(path):
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (os.name == 'nt' and bool(getattr(st, 'st_file_attributes', 0) & 0x400))


def _sha256_file(path):
    h = hashlib.sha256()
    with pathlib.Path(path).open('rb') as fp:
        for chunk in iter(lambda: fp.read(256 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def _audit_tree_no_symlinks(dir_path, label, *, allow_internal_links=False):
    """Walk `dir_path` (`followlinks=False`) and reject symlinks/reparse points (optionally allowing internal links)."""
    dp = pathlib.Path(dir_path)
    if not dp.exists() and not dp.is_symlink():
        return
    if _is_link_or_reparse(dp):
        raise ValueError(f'Symlink/reparse {label} directory is not allowed.')
    if not dp.is_dir():
        raise ValueError(f'Invalid {label} directory.')
    dp_res = dp.resolve()
    for cur_root, dirnames, filenames in os.walk(dp_res, followlinks=False):
        cur = pathlib.Path(cur_root)
        for name in (*dirnames, *filenames):
            entry = cur / name
            if not _is_link_or_reparse(entry):
                continue
            if allow_internal_links and stat.S_ISLNK(os.lstat(entry).st_mode):
                try:
                    target = entry.resolve(strict=False)
                except OSError:
                    raise ValueError(f'Unresolvable symlink inside {label}.') from None
                if target == dp_res or dp_res in target.parents:
                    continue
            raise ValueError(f'Symlink/reparse point inside {label} is not allowed.')


def _check_safe_path_inside(root, rel_path):
    """Resolve a workspace-relative POSIX path strictly inside `root` without following symlinks."""
    if not isinstance(rel_path, str) or not rel_path or len(rel_path) > 400 or '\x00' in rel_path:
        raise ValueError('Dependency path must be a clean workspace-relative path.')
    clean = rel_path.replace('\\', '/').strip()
    if clean.startswith('/') or re.match(r'^[a-zA-Z]:', clean) or clean.startswith('~'):
        raise ValueError('Absolute or home-relative paths are not allowed in deps arguments.')
    parts = [p for p in clean.split('/') if p not in ('', '.')]
    if any(p == '..' for p in parts):
        raise ValueError('Parent directory traversal (..) is not allowed in deps arguments.')
    root_res = pathlib.Path(root).resolve()
    cur = root_res
    for part in parts:
        cur = cur / part
        if _is_link_or_reparse(cur):
            raise ValueError(f'Symlink/reparse point is not allowed: {rel_path}')
    res = cur.resolve()
    if res != root_res and root_res not in res.parents:
        raise ValueError('Path escapes workspace boundary.')
    return res


def _is_allowed_registry_url(raw_url, allowed_hosts):
    """Return True strictly if `raw_url` is HTTPS on one of `allowed_hosts` with no credentials."""
    try:
        p = urllib.parse.urlsplit(str(raw_url or '').strip())
    except ValueError:
        return False
    if p.scheme.lower() != 'https' or not p.hostname or p.username or p.password:
        return False
    host = p.hostname.lower().strip('.')
    return host in allowed_hosts


def _validate_python_version(ver):
    if ver is None or str(ver).strip() == '':
        return None
    s = str(ver).strip()
    if not PY_VER_RE.fullmatch(s):
        raise ValueError('python_version must be in format "3.X" (e.g. "3.11", "3.12").')
    return s


def _validate_pip_spec(spec):
    s = str(spec or '').strip()
    if not s or len(s) > 256 or CMD_META_RE.search(s) or '@' in s or '://' in s or '/' in s or '\\' in s or '^' in s:
        raise ValueError(f'Invalid or unsafe Python package specifier: {spec!r}')
    if not PEP508_SPEC_RE.fullmatch(s):
        raise ValueError(f'Only standard PyPI package specifiers (e.g. pytest>=9,<10) are allowed: {spec!r}')
    return s


def _validate_pip_spec_with_marker(raw_spec):
    """Validate a PEP 508 requirement string (name + optional version + optional `; env_marker`)."""
    s = str(raw_spec or '').strip()
    if not s or len(s) > 512 or '\x00' in s or '\r' in s or '\n' in s:
        raise ValueError(f'Invalid Python requirement: {raw_spec!r}')
    if s.count(';') > 1:
        raise ValueError(f'Invalid multiple semicolons in Python requirement: {raw_spec!r}')
    spec_part, has_semi, marker_part = s.partition(';')
    # Reject any embedded CLI flags (`--global-option`, `-f`, etc.) before OR after `;`.
    for tok in spec_part.split() + (marker_part.split() if has_semi else []):
        if tok.startswith('-'):
            raise ValueError(f'Disallowed option in Python requirement: {tok[:60]}')
    _validate_pip_spec(spec_part.strip())
    if has_semi:
        mk = marker_part.strip()
        if not mk or not PEP508_MARKER_RE.fullmatch(mk) or '@' in mk or '://' in mk or '--' in mk:
            raise ValueError(f'Invalid or unsafe PEP 508 environment marker: {mk[:80]}')
    return s


def _validate_npm_spec(spec, *, name_only=False):
    s = str(spec or '').strip()
    if not s or len(s) > 200 or CMD_META_RE.search(s) or '://' in s or '\\' in s or '..' in s:
        raise ValueError(f'Invalid or unsafe npm package specifier: {spec!r}')
    pat = NPM_NAME_RE if name_only else NPM_SPEC_RE
    if not pat.fullmatch(s):
        raise ValueError(f'Only standard registry npm package specifiers are allowed: {spec!r}')
    return s


def _validate_maven_coord(coord):
    s = str(coord or '').strip()
    if not s or len(s) > 256 or STRICT_CMD_BAT_RE.search(s) or '..' in s or '/' in s or '\\' in s:
        raise ValueError(f'Invalid Maven/Gradle coordinate: {coord!r}')
    if not MAVEN_COORD_RE.fullmatch(s):
        raise ValueError(f'Coordinate must match groupId:artifactId:version[:jar|pom]: {coord!r}')
    return s


def _validate_composer_spec(spec, *, name_only=False):
    s = str(spec or '').strip()
    if not s or len(s) > 200 or CMD_META_RE.search(s) or '://' in s or '\\' in s or '..' in s:
        raise ValueError(f'Invalid Composer package specifier: {spec!r}')
    pat = COMPOSER_NAME_RE if name_only else COMPOSER_SPEC_RE
    if not pat.fullmatch(s):
        raise ValueError(f'Only standard Packagist vendor/package specifiers are allowed: {spec!r}')
    return s


def _audit_requirements_file(root, req_path, *, depth=0, seen=None):
    """Audit a pip requirements file (and nested `-r` files) strictly against option/URL/sdist injections."""
    if depth > 4:
        raise ValueError('Requirements file nesting exceeds maximum depth of 4.')
    if seen is None:
        seen = set()
    rp = pathlib.Path(req_path).resolve()
    if rp in seen:
        raise ValueError('Circular -r reference in requirements file.')
    seen.add(rp)
    if _is_link_or_reparse(rp) or not rp.is_file():
        raise ValueError(f'Requirements file not found or invalid: {rp.name}')
    if rp.stat().st_size > 256 * 1024:
        raise ValueError('Requirements file exceeds 256 KB safety limit.')

    raw = rp.read_text(encoding='utf-8-sig', errors='replace')
    buf = ''
    for raw_ln in raw.splitlines():
        s = raw_ln.strip()
        if s.endswith('\\') and not s.endswith('\\\\'):
            buf += s[:-1] + ' '
            continue
        line = (buf + s).strip()
        buf = ''
        if not line or line.startswith('#'):
            continue
        if ' #' in line:
            line = line.split(' #', 1)[0].strip()
        if not line:
            continue
        if line.startswith('-'):
            # Strictly accept ONLY a standalone `-r <clean_path>` or `--requirement=<clean_path>` (no extra options!).
            parts = line.split()
            nested = None
            if len(parts) == 2 and parts[0].lower() in ('-r', '--requirement'):
                nested = parts[1]
            elif len(parts) == 1 and parts[0].lower().startswith('--requirement='):
                nested = parts[0].split('=', 1)[1]
            if (not nested or nested.startswith('-') or not re.fullmatch(r'[A-Za-z0-9._/-]+', nested)
                    or '..' in nested.split('/')):
                raise ValueError(f'Disallowed pip option or malformed -r path inside {rp.name}: {line[:80]}')
            root_res = pathlib.Path(root).resolve()
            try:
                nested_rel = (rp.parent / nested).resolve().relative_to(root_res).as_posix()
            except ValueError:
                raise ValueError('Nested -r requirements path escapes workspace boundary.') from None
            nested_abs = _check_safe_path_inside(root, nested_rel)
            _audit_requirements_file(root, nested_abs, depth=depth + 1, seen=seen)
            continue

        # Strip and strictly validate trailing `--hash=sha...` tokens from the full line first.
        tokens = line.split()
        kept = []
        for tok in tokens:
            if tok.startswith('--hash='):
                if not re.fullmatch(r'--hash=sha(?:256|384|512):[a-fA-F0-9]{64,128}', tok):
                    raise ValueError(f'Invalid --hash option in {rp.name}: {tok[:60]}')
                continue
            if tok.startswith('-'):
                raise ValueError(f'Disallowed pip option in {rp.name}: {tok[:60]}')
            kept.append(tok)
        _validate_pip_spec_with_marker(' '.join(kept))
    if buf:
        raise ValueError(f'Malformed trailing continuation in {rp.name}.')


def _audit_uv_lock(lock_path):
    """Audit `uv.lock` strictly: allow ONLY official PyPI registry + files.pythonhosted.org wheel URLs."""
    lp = pathlib.Path(lock_path)
    if _is_link_or_reparse(lp) or not lp.is_file():
        raise ValueError('Invalid uv.lock file.')
    if lp.stat().st_size > MAX_LOCKFILE_BYTES:
        raise ValueError('uv.lock exceeds 16 MB safety limit.')
    if tomllib is None:
        raise ValueError('tomllib is unavailable to audit uv.lock.')
    try:
        doc = tomllib.loads(lp.read_text(encoding='utf-8-sig'))
    except Exception as exc:
        raise ValueError(f'Invalid uv.lock: {exc}') from None
    for pkg in doc.get('package') or []:
        if not isinstance(pkg, dict):
            continue
        src = pkg.get('source')
        if isinstance(src, dict):
            keys = set(src.keys())
            if keys == {'virtual'} and src.get('virtual') == '.':
                pass
            elif keys == {'registry'} and str(src.get('registry') or '').rstrip('/') == 'https://pypi.org/simple':
                pass
            else:
                raise ValueError(f'Unsafe uv.lock package source for "{pkg.get("name", "?")}": {src}')
        sdist = pkg.get('sdist')
        if isinstance(sdist, dict) and sdist.get('url'):
            if not _is_allowed_registry_url(sdist['url'], OFFICIAL_PYPI_WHEEL_HOSTS):
                raise ValueError(f'Unsafe sdist URL in uv.lock for "{pkg.get("name", "?")}".')
        for whl in pkg.get('wheels') or []:
            if isinstance(whl, dict) and whl.get('url'):
                if not _is_allowed_registry_url(whl['url'], OFFICIAL_PYPI_WHEEL_HOSTS):
                    raise ValueError(f'Unsafe wheel URL in uv.lock for "{pkg.get("name", "?")}".')


def _audit_pyproject_toml(root, target_dir):
    pp = pathlib.Path(target_dir) / 'pyproject.toml'
    if not pp.exists() and not pp.is_symlink():
        raise ValueError('pyproject.toml not found in target directory.')
    if _is_link_or_reparse(pp) or not pp.is_file() or pp.stat().st_size > 256 * 1024:
        raise ValueError('Invalid or oversized pyproject.toml.')
    if tomllib is None:
        raise ValueError('tomllib is unavailable in this Python runtime.')
    try:
        doc = tomllib.loads(pp.read_text(encoding='utf-8-sig'))
    except Exception as exc:
        raise ValueError(f'Invalid pyproject.toml: {exc}') from None
    uv_cfg = (doc.get('tool') or {}).get('uv')
    if isinstance(uv_cfg, dict):
        bad_keys = sorted(set(uv_cfg.keys()) - ALLOWED_TOOL_UV_KEYS)
        if bad_keys:
            raise ValueError(f'Disallowed [tool.uv] keys in pyproject.toml: {", ".join(bad_keys)}')
        for dep in uv_cfg.get('dev-dependencies') or []:
            if not isinstance(dep, str):
                raise ValueError('Invalid [tool.uv].dev-dependencies entry.')
            _validate_pip_spec_with_marker(dep)

    proj = doc.get('project') or {}
    all_deps = list(proj.get('dependencies') or [])
    opt = proj.get('optional-dependencies') or {}
    if isinstance(opt, dict):
        for vals in opt.values():
            if isinstance(vals, list):
                all_deps.extend(vals)
    # Audit PEP 735 [dependency-groups]
    dep_groups = doc.get('dependency-groups') or {}
    if isinstance(dep_groups, dict):
        for grp_name, items in dep_groups.items():
            if not isinstance(items, list):
                raise ValueError(f'Invalid [dependency-groups.{grp_name}] entry.')
            for item in items:
                if isinstance(item, str):
                    all_deps.append(item)
                elif isinstance(item, dict) and set(item.keys()) == {'include-group'} and isinstance(item['include-group'], str):
                    continue
                else:
                    raise ValueError(f'Unsupported [dependency-groups.{grp_name}] item.')

    for dep in all_deps:
        if not isinstance(dep, str):
            raise ValueError('Invalid dependency entry in pyproject.toml.')
        _validate_pip_spec_with_marker(dep)

    uv_lock = pathlib.Path(target_dir) / 'uv.lock'
    if uv_lock.exists() or uv_lock.is_symlink():
        _audit_uv_lock(uv_lock)


def _discover_host_python_dirs(configured_python=''):
    """Discover trusted host Python installation directories (never inside any workspace)."""
    dirs = set()
    cur = pathlib.Path(sys.executable)
    if cur.is_file():
        dirs.add(cur.resolve().parent)
    if configured_python:
        cp = pathlib.Path(str(configured_python).strip())
        if cp.is_file():
            dirs.add(cp.resolve().parent)
            pv = cp.parent.parent / 'pyvenv.cfg'
            if pv.is_file():
                for ln in pv.read_text(encoding='utf-8', errors='replace').splitlines():
                    if '=' in ln and ln.split('=', 1)[0].strip().lower() == 'home':
                        hd = pathlib.Path(ln.split('=', 1)[1].strip())
                        if hd.is_dir():
                            dirs.add(hd.resolve())
    if os.name == 'nt':
        py_launcher = shutil.which('py')
        if py_launcher:
            try:
                proc = subprocess.run(
                    [py_launcher, '-0p'], capture_output=True, text=True,
                    encoding='utf-8', errors='replace', timeout=5, creationflags=0x08000000,
                )
                for ln in (proc.stdout or '').splitlines():
                    m = re.search(r'([A-Za-z]:\\[^\r\n]+?python\.exe)\b', ln, re.I)
                    if m and os.path.isfile(m.group(1)):
                        dirs.add(pathlib.Path(m.group(1)).resolve().parent)
            except Exception:
                pass
        for base in (
            pathlib.Path(os.environ.get('PROGRAMFILES', r'C:\Program Files')),
            pathlib.Path(os.environ.get('LOCALAPPDATA', '')) / 'Programs' / 'Python',
            pathlib.Path(os.environ.get('APPDATA', '')) / 'uv' / 'python',
        ):
            if base.is_dir():
                for py_exe in base.glob('*/python.exe'):
                    if py_exe.is_file():
                        dirs.add(py_exe.resolve().parent)
    else:
        for minor in range(8, 20):
            found = shutil.which(f'python3.{minor}')
            if found:
                dirs.add(pathlib.Path(found).resolve().parent)
        uv_py = pathlib.Path.home() / '.local' / 'share' / 'uv' / 'python'
        if uv_py.is_dir():
            for py_exe in uv_py.glob('*/bin/python3*'):
                if py_exe.is_file():
                    dirs.add(py_exe.resolve().parent)
    return dirs


def _probe_python_minor(py_exe):
    try:
        proc = subprocess.run(
            [str(py_exe), '-I', '-S', '-c', 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")'],
            capture_output=True, text=True, encoding='utf-8', errors='replace',
            timeout=5, creationflags=0x08000000 if os.name == 'nt' else 0,
        )
        if proc.returncode == 0:
            return (proc.stdout or '').strip()
    except Exception:
        pass
    return ''


def _resolve_base_python(configured_python='', python_version=None):
    """Find a trusted host base Python interpreter matching optional `python_version` (e.g. '3.11')."""
    want = _validate_python_version(python_version)
    raw = str(configured_python or '').strip()

    def _to_base(p):
        p = pathlib.Path(p)
        if os.name == 'nt' and p.name.lower() == 'pythonw.exe' and p.with_name('python.exe').is_file():
            p = p.with_name('python.exe')
        if not p.is_file():
            return None
        pyvenv = p.parent.parent / 'pyvenv.cfg'
        if pyvenv.is_file():
            for ln in pyvenv.read_text(encoding='utf-8', errors='replace').splitlines():
                if '=' in ln and ln.split('=', 1)[0].strip().lower() == 'home':
                    base_dir = pathlib.Path(ln.split('=', 1)[1].strip())
                    bp = base_dir / ('python.exe' if os.name == 'nt' else 'python3')
                    if not bp.is_file() and os.name != 'nt':
                        bp = base_dir / 'python'
                    if bp.is_file():
                        return bp.resolve()
        return p.resolve()

    if want is None:
        for cand in (raw, sys.executable):
            if cand:
                bp = _to_base(cand)
                if bp is not None:
                    return bp
        raise ValueError('No usable host Python executable found to manage workspace .venv.')

    if os.name == 'nt':
        py_launcher = shutil.which('py')
        if py_launcher:
            try:
                proc = subprocess.run(
                    [py_launcher, f'-{want}', '-I', '-S', '-c', 'import sys; print(sys.executable)'],
                    capture_output=True, text=True, encoding='utf-8', errors='replace',
                    timeout=5, creationflags=0x08000000,
                )
                found = (proc.stdout or '').strip()
                if proc.returncode == 0 and found and os.path.isfile(found):
                    return pathlib.Path(found).resolve()
            except Exception:
                pass
    else:
        found = shutil.which(f'python{want}')
        if found and os.path.isfile(found):
            return pathlib.Path(found).resolve()

    checked = set()
    for d in _discover_host_python_dirs(configured_python):
        for name in (('python.exe',) if os.name == 'nt' else (f'python{want}', 'python3', 'python')):
            cand = d / name
            if cand.is_file() and str(cand) not in checked:
                checked.add(str(cand))
                if _probe_python_minor(cand) == want:
                    return cand.resolve()

    uv_exe = shutil.which('uv')
    if uv_exe:
        try:
            proc = subprocess.run(
                [uv_exe, 'python', 'find', '--no-config', '--no-python-downloads', want],
                capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=10, creationflags=0x08000000 if os.name == 'nt' else 0,
            )
            found = (proc.stdout or '').strip()
            if proc.returncode == 0 and found and os.path.isfile(found):
                return pathlib.Path(found).resolve()
        except Exception:
            pass

    raise ValueError(
        f'Python {want} is not installed on this host. '
        f'Install Python {want} on the host (or omit python_version to use the host default Python).'
    )


def _find_trusted_pip_runner(base_py):
    """Locate trusted host `pip/__pip-runner__.py` under `base_py` or the current server Python."""
    bases = [pathlib.Path(base_py).resolve(), pathlib.Path(sys.executable).resolve()]
    for bp in bases:
        root_d = bp.parent if os.name == 'nt' else bp.parent.parent
        cands = (
            [root_d / 'Lib' / 'site-packages' / 'pip' / '__pip-runner__.py']
            if os.name == 'nt'
            else list((root_d / 'lib').glob('python*/site-packages/pip/__pip-runner__.py'))
            + list((root_d / 'lib64').glob('python*/site-packages/pip/__pip-runner__.py'))
            + list((root_d / 'lib').glob('python*/dist-packages/pip/__pip-runner__.py'))
            + list((root_d / 'lib64').glob('python*/dist-packages/pip/__pip-runner__.py'))
        )
        for c in cands:
            if c.is_file() and not _is_link_or_reparse(c):
                return c.resolve()
    seen_bp = set()
    for bp in bases:
        if os.name == 'nt' and bp.name.lower() == 'pythonw.exe' and bp.with_name('python.exe').is_file():
            bp = bp.with_name('python.exe')
        if not bp.is_file() or str(bp) in seen_bp:
            continue
        seen_bp.add(str(bp))
        try:
            proc = subprocess.run(
                [str(bp), '-I', '-c', 'import pip, pathlib; print(pathlib.Path(pip.__file__).resolve().with_name("__pip-runner__.py"))'],
                cwd=str(bp.parent),
                capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=10, creationflags=0x08000000 if os.name == 'nt' else 0,
            )
            found = (proc.stdout or '').strip()
            if proc.returncode == 0 and found:
                fp = pathlib.Path(found)
                if fp.is_file() and not _is_link_or_reparse(fp):
                    return fp.resolve()
        except Exception:
            pass
    return None


def _audit_venv_dir(venv_dir, root, trusted_base_dirs, *, verify_binary_hash=True):
    """Audit `<workspace>/.venv` strictly against symlinks, tampered binaries, sitecustomize, or untrusted home."""
    vd = pathlib.Path(venv_dir)
    root_res = pathlib.Path(root).resolve()
    if _is_link_or_reparse(vd) or not vd.is_dir():
        raise ValueError('Invalid workspace .venv directory.')
    vd_res = vd.resolve()
    cfg = vd_res / 'pyvenv.cfg'
    if _is_link_or_reparse(cfg) or not cfg.is_file():
        raise ValueError('Workspace .venv is missing a valid pyvenv.cfg.')
    home_val = ''
    for ln in cfg.read_text(encoding='utf-8', errors='replace').splitlines():
        if '=' in ln:
            k, v = ln.split('=', 1)
            if k.strip().lower() == 'home':
                home_val = v.strip()
                break
    if not home_val:
        raise ValueError('Workspace .venv pyvenv.cfg has no home directive.')
    home_path = pathlib.Path(home_val).resolve()
    if home_path == root_res or root_res in home_path.parents:
        raise ValueError('Workspace .venv home cannot point inside the workspace.')
    norm_home = os.path.normcase(str(home_path))
    allowed_homes = {os.path.normcase(str(pathlib.Path(d).resolve())) for d in trusted_base_dirs if d}
    if not allowed_homes or norm_home not in allowed_homes:
        raise ValueError('Workspace .venv points to an untrusted Python base directory.')

    bin_dir = vd_res / ('Scripts' if os.name == 'nt' else 'bin')
    if _is_link_or_reparse(bin_dir) or not bin_dir.is_dir():
        raise ValueError('Workspace .venv Scripts/bin directory is invalid.')
    py_exe = bin_dir / ('python.exe' if os.name == 'nt' else 'python')
    if os.name == 'nt' and _is_link_or_reparse(py_exe):
        raise ValueError('Symlink python.exe in workspace .venv is not allowed.')
    if not py_exe.is_file():
        raise ValueError('Workspace .venv Python binary is missing.')

    # On Windows, verify copied `.venv/Scripts/python.exe` SHA-256 matches trusted base Python launcher.
    if os.name == 'nt' and verify_binary_hash:
        expected_hashes = set()
        for cand in (
            home_path / 'python.exe',
            home_path / 'Lib' / 'venv' / 'scripts' / 'nt' / 'python.exe',
            home_path / 'Lib' / 'venv' / 'scripts' / 'nt' / 'venvlauncher.exe',
        ):
            if cand.is_file() and not _is_link_or_reparse(cand):
                expected_hashes.add(_sha256_file(cand))
        if expected_hashes and _sha256_file(py_exe) not in expected_hashes:
            raise ValueError('Workspace .venv python.exe does not match trusted host base Python.')

    # Walk `.venv` rejecting symlinks/reparse points (except POSIX bin/python* -> trusted home and lib64 -> lib).
    for cur_root, dirnames, filenames in os.walk(vd_res, followlinks=False):
        cur = pathlib.Path(cur_root)
        for name in (*dirnames, *filenames):
            entry = cur / name
            if not _is_link_or_reparse(entry):
                continue
            if os.name != 'nt' and stat.S_ISLNK(os.lstat(entry).st_mode):
                if cur == vd_res and name == 'lib64' and os.readlink(entry) == 'lib':
                    continue
                if cur == bin_dir and name.startswith('python'):
                    try:
                        tgt = entry.resolve(strict=True)
                    except OSError:
                        raise ValueError('Unresolvable python symlink in workspace .venv.') from None
                    if os.path.normcase(str(tgt.parent)) in allowed_homes or tgt.parent == bin_dir:
                        continue
            raise ValueError(f'Symlink/reparse point inside workspace .venv is blocked: {name}')

    for bad_pip in FORBIDDEN_PIP_CONFIGS:
        if (vd_res / bad_pip).exists() or (vd_res / bad_pip).is_symlink():
            raise ValueError(f'Disallowed {bad_pip} found inside workspace .venv.')

    site_candidates = [vd_res / 'Lib' / 'site-packages'] if os.name == 'nt' else list((vd_res / 'lib').glob('python*/site-packages'))
    for sp in site_candidates:
        if sp.is_dir():
            for bad in ('sitecustomize.py', 'usercustomize.py'):
                if (sp / bad).exists() or (sp / bad).is_symlink():
                    raise ValueError(f'Disallowed {bad} found inside workspace .venv.')
    return py_exe


def _sanitize_workspace_venv(venv_dir):
    """Scrub host path/username leaks from `.venv/pyvenv.cfg`, remove `activate*`, and normalize POSIX shebangs."""
    vd = pathlib.Path(venv_dir).resolve()
    cfg = vd / 'pyvenv.cfg'
    if cfg.is_file() and not _is_link_or_reparse(cfg):
        kept = []
        for ln in cfg.read_text(encoding='utf-8', errors='replace').splitlines():
            key = ln.split('=', 1)[0].strip().lower() if '=' in ln else ''
            if key in ('command', 'executable'):
                continue
            kept.append(ln)
        cfg.write_text('\n'.join(kept) + '\n', encoding='utf-8')
    bin_dir = vd / ('Scripts' if os.name == 'nt' else 'bin')
    if bin_dir.is_dir() and not _is_link_or_reparse(bin_dir):
        for name in ('activate', 'activate.bat', 'activate.csh', 'activate.fish', 'activate.nu', 'activate.ps1', 'Activate.ps1', 'deactivate.bat'):
            fp = bin_dir / name
            if fp.is_file() and not _is_link_or_reparse(fp):
                fp.unlink(missing_ok=True)
        if os.name != 'nt':
            prefix_bytes = f'#!{vd}/bin/python'.encode('utf-8')
            for fp in bin_dir.iterdir():
                if not fp.is_file() or _is_link_or_reparse(fp):
                    continue
                try:
                    if fp.stat().st_size > 256 * 1024:
                        continue
                    raw = fp.read_bytes()
                    if raw.startswith(prefix_bytes):
                        nl = raw.find(b'\n')
                        if nl > 0:
                            fp.write_bytes(b'#!/usr/bin/env python\n' + raw[nl + 1:])
                except OSError:
                    pass


def _ensure_workspace_venv(root, base_py, *, configured_python='', recreate=False, timeout=180):
    """Ensure `<workspace>/.venv` exists, passes security audit, and is OPSEC-sanitized."""
    root_res = pathlib.Path(root).resolve()
    venv_dir = root_res / '.venv'
    trusted_dirs = _discover_host_python_dirs(configured_python) | {base_py.parent.resolve()}
    if (venv_dir.exists() or venv_dir.is_symlink()) and not recreate:
        py_exe = _audit_venv_dir(venv_dir, root_res, trusted_dirs)
        _sanitize_workspace_venv(venv_dir)
        return py_exe
    if recreate and (venv_dir.exists() or venv_dir.is_symlink()):
        if _is_link_or_reparse(venv_dir) or venv_dir.is_file():
            venv_dir.unlink(missing_ok=True)
        else:
            shutil.rmtree(venv_dir)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('PYTHON', 'PIP_', 'VIRTUAL_ENV'))}
    proc = subprocess.run(
        [str(base_py), '-I', '-m', 'venv', '--without-pip', str(venv_dir)],
        cwd=root_res, env=env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, encoding='utf-8', errors='replace',
        timeout=timeout, creationflags=0x08000000 if os.name == 'nt' else 0,
    )
    if proc.returncode != 0:
        msg = redact_text((proc.stderr or proc.stdout or '').strip())[:600]
        raise ValueError(f'Failed to create workspace .venv: {msg}')
    py_exe = _audit_venv_dir(venv_dir, root_res, trusted_dirs)
    _sanitize_workspace_venv(venv_dir)
    return py_exe


def _audit_npm_dep_mapping(section_name, obj, *, depth=0):
    """Recursively audit package.json dependency/overrides/resolutions mappings (supports nested dicts)."""
    if depth > 6:
        raise ValueError(f'Excessive nesting in package.json "{section_name}".')
    if not isinstance(obj, dict):
        return
    for name, val in obj.items():
        if isinstance(val, dict):
            _audit_npm_dep_mapping(f'{section_name}.{name}', val, depth=depth + 1)
            continue
        if not isinstance(val, str):
            continue
        v = val.strip()
        vlow = v.lower()
        if (UNSAFE_URL_SCHEME_RE.search(vlow)
                or vlow.startswith(('file:', 'link:', 'portal:', 'patch:', 'directory:', 'git+', 'github:', 'http://', 'https://'))
                or '../' in v or '..\\' in v):
            raise ValueError(f'Unsafe dependency source in package.json "{section_name}.{name}": {v[:80]}')


def _audit_npm_lock_json(lock_path):
    """Audit package-lock.json / npm-shrinkwrap.json (v1 recursive dependencies + v2/v3 packages)."""
    lp = pathlib.Path(lock_path)
    if _is_link_or_reparse(lp) or not lp.is_file():
        raise ValueError(f'Invalid {lp.name}.')
    if lp.stat().st_size > MAX_LOCKFILE_BYTES:
        raise ValueError(f'{lp.name} exceeds 16 MB safety limit.')
    try:
        ldoc = json.loads(lp.read_text(encoding='utf-8-sig'))
    except ValueError as exc:
        raise ValueError(f'Invalid {lp.name}: {exc}') from None
    if not isinstance(ldoc, dict):
        raise ValueError(f'{lp.name} must be a JSON object.')

    def _check_resolved(val, label):
        if isinstance(val, str) and val.strip():
            if not _is_allowed_registry_url(val, OFFICIAL_NODE_HOSTS):
                raise ValueError(f'Unsafe resolved URL in {lp.name} ({label[:60]}).')

    pkgs = ldoc.get('packages')
    if isinstance(pkgs, dict):
        for k, meta in pkgs.items():
            if not isinstance(meta, dict):
                continue
            if meta.get('link') is True:
                raise ValueError(f'Local link package in {lp.name} ({k[:60]}) is blocked.')
            _check_resolved(meta.get('resolved'), k)

    def _walk_v1_deps(deps_map, depth=0):
        if depth > 16 or not isinstance(deps_map, dict):
            return
        for k, meta in deps_map.items():
            if not isinstance(meta, dict):
                continue
            _check_resolved(meta.get('resolved'), k)
            ver = meta.get('version')
            if isinstance(ver, str) and (UNSAFE_URL_SCHEME_RE.search(ver) or ver.lower().startswith(('file:', 'git+', 'http://', 'https://'))):
                raise ValueError(f'Unsafe v1 lockfile version in {lp.name} ({k[:60]}).')
            if isinstance(meta.get('dependencies'), dict):
                _walk_v1_deps(meta['dependencies'], depth + 1)

    _walk_v1_deps(ldoc.get('dependencies'))


def _audit_text_node_lock(lock_path):
    """Audit pnpm-lock.yaml or yarn.lock strictly against non-official registry URLs and file/git/link specs."""
    lp = pathlib.Path(lock_path)
    if _is_link_or_reparse(lp) or not lp.is_file():
        raise ValueError(f'Invalid {lp.name}.')
    if lp.stat().st_size > MAX_LOCKFILE_BYTES:
        raise ValueError(f'{lp.name} exceeds 16 MB safety limit.')
    raw = lp.read_text(encoding='utf-8-sig', errors='replace')
    for url_m in re.finditer(r'https?://[^\s"\'<>#]+', raw, re.I):
        if not _is_allowed_registry_url(url_m.group(0), OFFICIAL_NODE_HOSTS):
            raise ValueError(f'Unsafe non-official URL in {lp.name}.')
    if re.search(r'(?im)(?:^|[\s"\'@,{(:])(?:file:|link:|portal:|patch:|directory:|git\+|ssh://|github:|gitlab:|bitbucket:)', raw):
        raise ValueError(f'Unsafe local/git/link dependency protocol in {lp.name}.')


def _audit_node_dir(root, target_dir):
    """Audit Node.js directory: forbid rc/workspace/pnpmfile configs, symlinks, and non-registry URLs."""
    td = pathlib.Path(target_dir).resolve()
    root_res = pathlib.Path(root).resolve()
    cur = td
    while True:
        for bad_rc in FORBIDDEN_NODE_CONFIGS:
            p = cur / bad_rc
            if p.exists() or p.is_symlink():
                raise ValueError(f'Workspace config "{bad_rc}" is blocked during host dependency installation.')
        if cur == root_res or root_res not in cur.parents:
            break
        cur = cur.parent

    pkg_path = td / 'package.json'
    if pkg_path.exists() or pkg_path.is_symlink():
        if _is_link_or_reparse(pkg_path) or not pkg_path.is_file() or pkg_path.stat().st_size > 1024 * 1024:
            raise ValueError('Invalid or oversized package.json.')
        try:
            doc = json.loads(pkg_path.read_text(encoding='utf-8-sig'))
        except ValueError as exc:
            raise ValueError(f'Invalid package.json: {exc}') from None
        if not isinstance(doc, dict):
            raise ValueError('package.json must be a JSON object.')
        if 'pnpm' in doc:
            raise ValueError('"pnpm" config block in package.json is blocked during host dependency installation.')
        if 'workspaces' in doc:
            raise ValueError('"workspaces" block in package.json is blocked during host dependency installation.')
        pm = doc.get('packageManager')
        if pm is not None:
            if not isinstance(pm, str) or not re.fullmatch(r'(?:npm|pnpm|yarn)@\d+\.\d+\.\d+', pm.strip()):
                raise ValueError('Unsafe "packageManager" field in package.json is blocked.')
        for section in ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies', 'overrides', 'resolutions'):
            _audit_npm_dep_mapping(section, doc.get(section))

    for json_lock in ('package-lock.json', 'npm-shrinkwrap.json'):
        lp = td / json_lock
        if lp.exists() or lp.is_symlink():
            _audit_npm_lock_json(lp)
    for text_lock in ('pnpm-lock.yaml', 'yarn.lock'):
        lp = td / text_lock
        if lp.exists() or lp.is_symlink():
            _audit_text_node_lock(lp)

    _audit_tree_no_symlinks(td / 'node_modules', 'node_modules', allow_internal_links=True)


def _audit_maven_dir(root, target_dir, *, require_pom=True):
    """Audit Maven workspace: forbid `.mvn/` configs/extensions, unsafe pom.xml tags, and `.m2` symlinks."""
    td = pathlib.Path(target_dir).resolve()
    root_res = pathlib.Path(root).resolve()
    cur = td
    while True:
        mvn_dir = cur / '.mvn'
        if mvn_dir.exists() or mvn_dir.is_symlink():
            if _is_link_or_reparse(mvn_dir):
                raise ValueError('Symlink .mvn directory is blocked.')
            for bad in ('jvm.config', 'maven.config', 'extensions.xml'):
                if (mvn_dir / bad).exists() or (mvn_dir / bad).is_symlink():
                    raise ValueError(f'Workspace .mvn/{bad} is blocked during host Maven dependency resolution.')
        if cur == root_res or root_res not in cur.parents:
            break
        cur = cur.parent

    _audit_tree_no_symlinks(root_res / '.m2', '.m2')

    pom = td / 'pom.xml'
    if not pom.exists() and not pom.is_symlink():
        if require_pom:
            raise ValueError('pom.xml not found in target directory.')
        return
    if _is_link_or_reparse(pom) or not pom.is_file() or pom.stat().st_size > 1024 * 1024:
        raise ValueError('Invalid or oversized pom.xml.')
    raw = pom.read_text(encoding='utf-8-sig', errors='replace')
    if '<!doctype' in raw.lower() or '<!entity' in raw.lower():
        raise ValueError('XML DOCTYPE/ENTITY declarations in pom.xml are blocked.')
    try:
        tree = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f'Invalid pom.xml: {exc}') from None
    for el in tree.iter():
        tag = el.tag.rsplit('}', 1)[-1].lower()
        if tag in ('systempath', 'extensions', 'pluginrepositories', 'pluginrepository', 'modules'):
            raise ValueError(f'<{tag}> in pom.xml is blocked during host Maven dependency resolution.')
        if tag == 'relativepath' and (el.text or '').strip():
            raise ValueError('Non-empty <relativePath> in pom.xml <parent> is blocked.')
        if tag == 'repository':
            for child in el:
                if child.tag.rsplit('}', 1)[-1].lower() == 'url' and (child.text or '').strip():
                    if not _is_allowed_registry_url(child.text.strip(), OFFICIAL_MAVEN_HOSTS):
                        raise ValueError('Non-Maven-Central repository URL in pom.xml is blocked.')


def _parse_gradle_version_catalog(target_dir):
    """Parse pure-TOML `gradle/libs.versions.toml` into verified `group:artifact:version` coordinates."""
    cat = pathlib.Path(target_dir) / 'gradle' / 'libs.versions.toml'
    if _is_link_or_reparse(cat) or not cat.is_file() or cat.stat().st_size > 256 * 1024:
        raise ValueError('gradle/libs.versions.toml not found or invalid.')
    if tomllib is None:
        raise ValueError('tomllib is unavailable in this Python runtime.')
    try:
        doc = tomllib.loads(cat.read_text(encoding='utf-8-sig'))
    except Exception as exc:
        raise ValueError(f'Invalid gradle/libs.versions.toml: {exc}') from None
    versions = doc.get('versions') or {}
    libs = doc.get('libraries') or {}
    coords = []
    if not isinstance(libs, dict):
        return coords
    for _, entry in libs.items():
        if isinstance(entry, str):
            parts = entry.split(':')
            if len(parts) == 3:
                coords.append(_validate_maven_coord(entry))
        elif isinstance(entry, dict):
            mod = entry.get('module')
            if isinstance(mod, str) and ':' in mod:
                grp, art = mod.split(':', 1)
            else:
                grp, art = entry.get('group', ''), entry.get('name', '')
            ver_obj = entry.get('version')
            ver = ''
            if isinstance(ver_obj, str):
                ver = ver_obj
            elif isinstance(ver_obj, dict):
                if 'ref' in ver_obj and isinstance(versions.get(ver_obj['ref']), str):
                    ver = versions[ver_obj['ref']]
                elif isinstance(ver_obj.get('strictly'), str):
                    ver = ver_obj['strictly']
                elif isinstance(ver_obj.get('require'), str):
                    ver = ver_obj['require']
            if grp and art and ver:
                coords.append(_validate_maven_coord(f'{grp}:{art}:{ver}'))
    if not coords:
        raise ValueError('No concrete group:artifact:version coordinates found in gradle/libs.versions.toml.')
    if len(coords) > 64:
        raise ValueError('Gradle catalog exceeds 64-artifact per-call limit.')
    return coords


def _download_maven_central_coords(root_res, coords, *, timeout=300):
    """Download concrete Maven Central POM+JAR artifacts into `<workspace>/.m2/repository` via pure HTTPS."""
    _audit_tree_no_symlinks(root_res / '.m2', '.m2')
    m2_repo = root_res / '.m2' / 'repository'
    m2_repo.mkdir(parents=True, exist_ok=True)
    fetched = []
    for coord in coords:
        parts = coord.split(':')
        grp, art, ver = parts[0], parts[1], parts[2]
        ext = parts[3] if len(parts) >= 4 else 'jar'
        rel_dir = pathlib.PurePosixPath(*grp.split('.'), art, ver)
        dest_dir = m2_repo / pathlib.Path(*rel_dir.parts)
        dest_dir.mkdir(parents=True, exist_ok=True)
        for suffix in tuple(dict.fromkeys(('pom', ext))):
            fname = f'{art}-{ver}.{suffix}'
            url = f'{MAVEN_CENTRAL_BASE}/{rel_dir.as_posix()}/{fname}'
            dest = dest_dir / fname
            req = urllib.request.Request(url, headers={'User-Agent': 'GpuMcp-Deps/2.0'})
            try:
                with urllib.request.urlopen(req, timeout=min(60, timeout)) as resp:
                    clen = resp.headers.get('Content-Length')
                    if clen and int(clen) > MAX_MAVEN_JAR_BYTES:
                        raise ValueError(f'Artifact {fname} exceeds 128 MB limit.')
                    tmp = dest.with_suffix(f'.{os.getpid()}.part')
                    total = 0
                    try:
                        with tmp.open('wb') as out:
                            while True:
                                chunk = resp.read(256 * 1024)
                                if not chunk:
                                    break
                                total += len(chunk)
                                if total > MAX_MAVEN_JAR_BYTES:
                                    raise ValueError(f'Artifact {fname} exceeds 128 MB limit.')
                                out.write(chunk)
                        os.replace(tmp, dest)
                    finally:
                        tmp.unlink(missing_ok=True)
                fetched.append(f'{coord} ({suffix}, {total} bytes)')
            except Exception as exc:
                if suffix == 'pom' and ext != 'pom':
                    continue
                raise ValueError(f'Failed to download {coord} ({suffix}) from Maven Central: {redact_text(str(exc))[:300]}') from None
    return fetched


def _audit_cargo_dep_table(root_res, td, sec):
    if not isinstance(sec, dict):
        return
    for k, v in sec.items():
        if isinstance(v, dict):
            if 'git' in v or 'registry' in v or 'registry-index' in v:
                raise ValueError(f'Git or custom registry dependency "{k}" in Cargo.toml is blocked.')
            if 'path' in v:
                raw_p = str(v['path'])
                if raw_p.startswith(('/', '\\', '~')) or re.match(r'^[a-zA-Z]:', raw_p):
                    raise ValueError(f'Absolute path dependency "{k}" in Cargo.toml is blocked.')
                try:
                    rel_p = (td / raw_p).resolve().relative_to(root_res).as_posix()
                except ValueError:
                    raise ValueError(f'Path dependency "{k}" in Cargo.toml escapes workspace.') from None
                _check_safe_path_inside(root_res, rel_p)


def _check_no_dot_cargo(dir_path):
    cdir = pathlib.Path(dir_path) / '.cargo'
    if cdir.exists() or cdir.is_symlink():
        if _is_link_or_reparse(cdir):
            raise ValueError('Symlink .cargo directory is blocked.')
        for fn in ('config', 'config.toml', 'credentials', 'credentials.toml'):
            if (cdir / fn).exists() or (cdir / fn).is_symlink():
                raise ValueError(f'Workspace .cargo/{fn} is blocked during host cargo fetch.')


def _audit_cargo_toml_file(root_res, crate_dir, label='Cargo.toml'):
    _check_no_dot_cargo(crate_dir)
    ct = pathlib.Path(crate_dir) / 'Cargo.toml'
    if _is_link_or_reparse(ct) or not ct.is_file() or ct.stat().st_size > 512 * 1024:
        raise ValueError(f'{label} not found or invalid.')
    try:
        doc = tomllib.loads(ct.read_text(encoding='utf-8-sig'))
    except Exception as exc:
        raise ValueError(f'Invalid {label}: {exc}') from None
    if doc.get('patch') or doc.get('replace'):
        raise ValueError(f'[patch] and [replace] sections in {label} are blocked during host cargo fetch.')
    for sec_name in ('dependencies', 'dev-dependencies', 'build-dependencies'):
        _audit_cargo_dep_table(root_res, crate_dir, doc.get(sec_name))
    targets = doc.get('target')
    if isinstance(targets, dict):
        for tcfg in targets.values():
            if isinstance(tcfg, dict):
                for sec_name in ('dependencies', 'dev-dependencies', 'build-dependencies'):
                    _audit_cargo_dep_table(root_res, crate_dir, tcfg.get(sec_name))
    return doc


def _audit_cargo_dir(root, target_dir):
    td = pathlib.Path(target_dir).resolve()
    root_res = pathlib.Path(root).resolve()
    if tomllib is None:
        raise ValueError('tomllib is unavailable to audit Cargo.toml.')
    cur = td
    while True:
        _check_no_dot_cargo(cur)
        if cur == root_res or root_res not in cur.parents:
            break
        cur = cur.parent

    # Also reject any config/credentials planted inside CARGO_HOME (<workspace>/.cargo-cache).
    cargo_home = root_res / '.cargo-cache'
    _audit_tree_no_symlinks(cargo_home, '.cargo-cache')
    for fn in ('config', 'config.toml', 'credentials', 'credentials.toml'):
        if (cargo_home / fn).exists() or (cargo_home / fn).is_symlink():
            raise ValueError(f'Poisoned .cargo-cache/{fn} is blocked.')

    doc = _audit_cargo_toml_file(root_res, td, 'Cargo.toml')
    ws_sec = doc.get('workspace')
    if isinstance(ws_sec, dict):
        _audit_cargo_dep_table(root_res, td, ws_sec.get('dependencies'))
        for member in ws_sec.get('members') or []:
            if not isinstance(member, str) or member.startswith(('/', '\\', '~')) or '..' in member.replace('\\', '/').split('/'):
                raise ValueError('Cargo workspace member escapes workspace boundary.')
            for m_dir in (td.glob(member) if any(c in member for c in '*?[') else [td / member]):
                if _is_link_or_reparse(m_dir):
                    raise ValueError('Symlink Cargo workspace member directory is blocked.')
                m_toml = m_dir / 'Cargo.toml'
                if m_toml.exists() or m_toml.is_symlink():
                    try:
                        m_res = m_dir.resolve()
                        m_rel = m_res.relative_to(root_res).as_posix()
                    except ValueError:
                        raise ValueError('Cargo workspace member escapes workspace boundary.') from None
                    _check_safe_path_inside(root_res, m_rel)
                    m_cur = m_res
                    while m_cur != td and td in m_cur.parents:
                        _check_no_dot_cargo(m_cur)
                        m_cur = m_cur.parent
                    _audit_cargo_toml_file(root_res, m_res, f'{m_rel}/Cargo.toml')

    clock = td / 'Cargo.lock'
    if clock.exists() or clock.is_symlink():
        if _is_link_or_reparse(clock) or not clock.is_file() or clock.stat().st_size > MAX_LOCKFILE_BYTES:
            raise ValueError('Invalid or oversized Cargo.lock.')
        try:
            ldoc = tomllib.loads(clock.read_text(encoding='utf-8-sig'))
        except Exception as exc:
            raise ValueError(f'Invalid Cargo.lock: {exc}') from None
        for pkg in ldoc.get('package') or []:
            if isinstance(pkg, dict) and 'source' in pkg:
                if pkg['source'] not in OFFICIAL_CARGO_SOURCES:
                    raise ValueError(f'Non-crates.io source in Cargo.lock for "{pkg.get("name", "?")}": {pkg["source"]}')


def _audit_go_dir(root, target_dir):
    td = pathlib.Path(target_dir).resolve()
    root_res = pathlib.Path(root).resolve()
    cur = td
    while True:
        for bad in ('go.work', 'go.work.sum'):
            if (cur / bad).exists() or (cur / bad).is_symlink():
                raise ValueError(f'Workspace {bad} is blocked during host go mod download.')
        if cur == root_res or root_res not in cur.parents:
            break
        cur = cur.parent

    _audit_tree_no_symlinks(root_res / '.gomodcache', '.gomodcache')

    gm = td / 'go.mod'
    if _is_link_or_reparse(gm) or not gm.is_file() or gm.stat().st_size > 512 * 1024:
        raise ValueError('go.mod not found or invalid.')
    raw = gm.read_text(encoding='utf-8', errors='replace')
    in_replace = False
    for raw_ln in raw.splitlines():
        ln = raw_ln.split('//', 1)[0].strip()
        if not ln:
            continue
        if re.match(r'^replace\s*\(', ln):
            in_replace = True
            # Handle single-line `replace ( a => b )`
            inner = ln.split('(', 1)[1]
            if ')' in inner:
                in_replace = False
                inner = inner.split(')', 1)[0].strip()
            else:
                inner = inner.strip()
            if not inner:
                continue
            ln = inner
        elif in_replace and ln == ')':
            in_replace = False
            continue
        if re.match(r'^replace\s+', ln) or in_replace:
            if '=>' in ln:
                rhs = ln.split('=>', 1)[1].strip().split()[0]
                rhs = rhs.strip('"`')
                # If rhs looks like a local filesystem path (not a module@version), require it strictly inside workspace.
                if (rhs.startswith(('.', '/', '\\', '~')) or re.match(r'^[a-zA-Z]:', rhs)
                        or '../' in rhs or '..\\' in rhs):
                    if rhs.startswith(('/', '\\', '~')) or re.match(r'^[a-zA-Z]:', rhs):
                        raise ValueError('go.mod replace directive pointing to an absolute path is blocked.')
                    try:
                        rel_r = (td / rhs).resolve().relative_to(root_res).as_posix()
                    except ValueError:
                        raise ValueError('go.mod replace directive escapes workspace boundary.') from None
                    _check_safe_path_inside(root_res, rel_r)


def _audit_composer_dir(target_dir):
    td = pathlib.Path(target_dir).resolve()
    cj = td / 'composer.json'
    if not cj.exists() and not cj.is_symlink():
        raise ValueError('composer.json not found in target directory.')
    if _is_link_or_reparse(cj) or not cj.is_file() or cj.stat().st_size > 512 * 1024:
        raise ValueError('Invalid or oversized composer.json.')
    try:
        doc = json.loads(cj.read_text(encoding='utf-8-sig'))
    except ValueError as exc:
        raise ValueError(f'Invalid composer.json: {exc}') from None
    if not isinstance(doc, dict):
        raise ValueError('composer.json must be a JSON object.')
    if doc.get('repositories'):
        raise ValueError('Custom "repositories" in composer.json are blocked during host dependency installation.')
    cfg = doc.get('config')
    if isinstance(cfg, dict):
        bad_cfg = sorted(set(cfg.keys()) - ALLOWED_COMPOSER_CONFIG_KEYS)
        if bad_cfg:
            raise ValueError(f'Disallowed composer.json config keys: {", ".join(bad_cfg)}')

    clock = td / 'composer.lock'
    if clock.exists() or clock.is_symlink():
        if _is_link_or_reparse(clock) or not clock.is_file() or clock.stat().st_size > MAX_LOCKFILE_BYTES:
            raise ValueError('Invalid or oversized composer.lock.')
        try:
            ldoc = json.loads(clock.read_text(encoding='utf-8-sig'))
        except ValueError as exc:
            raise ValueError(f'Invalid composer.lock: {exc}') from None
        for sec in ('packages', 'packages-dev'):
            for pkg in ldoc.get(sec) or []:
                if not isinstance(pkg, dict):
                    continue
                for field in ('dist', 'source'):
                    obj = pkg.get(field)
                    if not isinstance(obj, dict):
                        continue
                    if str(obj.get('type') or '').lower() == 'path':
                        raise ValueError(f'Local path {field} in composer.lock ({pkg.get("name", "?")}) is blocked.')
                    url = obj.get('url')
                    if isinstance(url, str) and url.strip() and not _is_allowed_registry_url(url, OFFICIAL_COMPOSER_HOSTS):
                        raise ValueError(f'Unsafe {field} URL in composer.lock ({pkg.get("name", "?")}).')

    _audit_tree_no_symlinks(td / 'vendor', 'vendor', allow_internal_links=True)


def _resolve_node_cli(manager):
    """Resolve Node package manager directly to [node, cli.js] (including Corepack dist) to avoid Windows cmd.exe."""
    node_exe = shutil.which('node')
    node_real = str(pathlib.Path(node_exe).resolve()) if node_exe else None
    node_dir = pathlib.Path(node_real).parent if node_real else None

    if manager == 'npm':
        if node_dir:
            for cand in (
                node_dir / 'node_modules' / 'npm' / 'bin' / 'npm-cli.js',
                node_dir.parent / 'lib' / 'node_modules' / 'npm' / 'bin' / 'npm-cli.js',
            ):
                if cand.is_file():
                    return [node_real, str(cand)]
        exe = shutil.which('npm')
        if not exe:
            raise ValueError('npm is not installed on this host.')
        return [exe]
    if manager in ('pnpm', 'yarn'):
        js_rel = 'bin/pnpm.cjs' if manager == 'pnpm' else 'bin/yarn.js'
        if node_real:
            mgr_exe = shutil.which(manager)
            cands = []
            if mgr_exe:
                mdir = pathlib.Path(mgr_exe).resolve().parent
                cands.extend([
                    mdir / 'node_modules' / manager / js_rel,
                    mdir.parent / 'lib' / 'node_modules' / manager / js_rel,
                ])
            if node_dir:
                cands.extend([
                    node_dir / 'node_modules' / 'corepack' / 'dist' / f'{manager}.js',
                    node_dir.parent / 'lib' / 'node_modules' / 'corepack' / 'dist' / f'{manager}.js',
                ])
            for cand in cands:
                if cand.is_file():
                    return [node_real, str(cand)]
        exe = (shutil.which(f'{manager}.cmd') if os.name == 'nt' else None) or shutil.which(manager)
        if not exe:
            raise ValueError(f'{manager} is not installed on this host.')
        return [exe]
    raise ValueError(f'Unsupported Node package manager: {manager}')


def parse_deps_command(args=None, cmd=None, *, python_version=None):
    """Parse and strictly validate a dependency-management command."""
    py_ver = _validate_python_version(python_version)
    if (args is None) == (cmd is None):
        raise ValueError('Provide exactly one of: args (list[str]) or cmd (str).')
    if cmd is not None:
        if not isinstance(cmd, str) or not (1 <= len(cmd.strip()) <= 8192) or '\x00' in cmd:
            raise ValueError('deps cmd must be a non-empty string <= 8 KB.')
        if '\n' in cmd or '\r' in cmd:
            raise ValueError('Single-line deps command expected.')
        if CMD_META_RE.search(cmd):
            raise ValueError('Shell metacharacters (&, |, ;, %, !, `, $) are not allowed in deps commands.')
        try:
            tokens = shlex.split(cmd.strip(), posix=(os.name != 'nt'))
        except ValueError as exc:
            raise ValueError(f'Malformed deps cmd syntax: {exc}') from None
        if os.name == 'nt':
            tokens = [t[1:-1] if len(t) >= 2 and t[0] == t[-1] and t[0] in ('"', "'") else t for t in tokens]
    else:
        if not isinstance(args, list) or not (1 <= len(args) <= 64):
            raise ValueError('deps args must be a non-empty list of <= 64 strings.')
        tokens = []
        for a in args:
            if not isinstance(a, str) or not a or len(a) > 2048 or CMD_META_RE.search(a):
                raise ValueError('Each deps arg must be a clean string without shell metacharacters.')
            tokens.append(a)
    if not tokens:
        raise ValueError('deps command cannot be empty.')

    first = pathlib.PurePath(tokens[0]).name.lower()
    for suf in ('.exe', '.cmd', '.bat', '.ps1'):
        if first.endswith(suf):
            first = first[:-len(suf)]
    if first == 'gh':
        raise ValueError('gh (GitHub CLI) is strictly blocked.')

    if first in ('python', 'python3', 'py') or re.fullmatch(r'python3\.\d{1,2}', first):
        rest = tokens[1:]
        if re.fullmatch(r'python3\.\d{1,2}', first) and py_ver is None:
            py_ver = first[len('python'):]
        if first == 'py' and rest and re.fullmatch(r'-3\.\d{1,2}', rest[0]):
            py_ver = _validate_python_version(rest[0][1:])
            rest = rest[1:]
        if len(rest) >= 2 and rest[0] == '-m' and rest[1].lower() == 'pip':
            plan = _parse_pip_tokens('pip', rest[2:])
            plan['python_version'] = py_ver
            return plan
        if len(rest) >= 2 and rest[0] == '-m' and rest[1].lower() == 'venv':
            venv_tail = rest[2:]
            recreate = False
            for t in venv_tail:
                if t == '--clear':
                    recreate = True
                elif t in ('.venv', './.venv', '.\\.venv'):
                    continue
                else:
                    raise ValueError(f'venv target must be `.venv` (disallowed argument: {t}).')
            return {'manager': 'pip', 'action': 'venv', 'packages': [], 'req_files': [], 'flags': ['--clear'] if recreate else [], 'python_version': py_ver}
        raise ValueError('For Python deps, use `pip install ...`, `python -m pip install ...`, `py -3.11 -m venv .venv`, or `uv ...`.')

    if first in ('pip', 'pip3'):
        plan = _parse_pip_tokens('pip', tokens[1:])
        plan['python_version'] = py_ver
        return plan

    if first == 'uv':
        if len(tokens) < 2:
            raise ValueError('Specify a uv subcommand: `uv pip ...`, `uv venv [--python 3.11]`, or `uv sync`.')
        sub = tokens[1].lower()
        if sub == 'pip':
            plan = _parse_pip_tokens('uv', tokens[2:])
            plan['python_version'] = py_ver
            return plan
        if sub == 'venv':
            recreate = False
            i = 2
            while i < len(tokens):
                t = tokens[i]
                low = t.lower()
                if low in ('--python', '-p'):
                    if i + 1 >= len(tokens):
                        raise ValueError('Missing version after --python.')
                    py_ver = _validate_python_version(tokens[i + 1])
                    i += 2
                    continue
                if low.startswith('--python='):
                    py_ver = _validate_python_version(t.split('=', 1)[1])
                    i += 1
                    continue
                if low == '--clear':
                    recreate = True
                    i += 1
                    continue
                if t in ('.venv', './.venv', '.\\.venv'):
                    i += 1
                    continue
                raise ValueError(f'Disallowed option for uv venv: {t}')
            return {'manager': 'uv', 'action': 'venv', 'packages': [], 'req_files': [], 'flags': ['--clear'] if recreate else [], 'python_version': py_ver}
        if sub == 'sync':
            allowed_sync = {'--frozen', '--locked', '--all-extras', '--dev', '--no-dev'}
            flags = []
            i = 2
            while i < len(tokens):
                t = tokens[i]
                low = t.lower()
                if low == '--extra':
                    if i + 1 >= len(tokens) or not PEP508_NAME_RE.fullmatch(tokens[i + 1]):
                        raise ValueError('Invalid --extra value for uv sync.')
                    flags.extend(['--extra', tokens[i + 1]])
                    i += 2
                    continue
                if low in ('--python', '-p'):
                    if i + 1 >= len(tokens):
                        raise ValueError('Missing version after --python.')
                    py_ver = _validate_python_version(tokens[i + 1])
                    i += 2
                    continue
                if low in allowed_sync:
                    flags.append(low)
                    i += 1
                    continue
                raise ValueError(f'Disallowed option for uv sync: {t}')
            return {'manager': 'uv', 'action': 'sync', 'packages': [], 'req_files': [], 'flags': flags, 'python_version': py_ver}
        raise ValueError('Only `uv pip ...`, `uv venv`, and `uv sync` are supported for uv.')

    if first in ('npm', 'pnpm', 'yarn'):
        plan = _parse_node_tokens(first, tokens[1:])
        plan['python_version'] = None
        return plan

    if first in ('mvn', 'maven'):
        return _parse_maven_tokens(tokens[1:])

    if first in ('gradle', 'gradlew'):
        return _parse_gradle_tokens(tokens[1:])

    if first == 'cargo':
        if len(tokens) < 2 or tokens[1].lower() != 'fetch':
            raise ValueError('Only `cargo fetch [--locked|--frozen]` is allowed on host (run cargo build/test inside offline sandbox).')
        flags = []
        for t in tokens[2:]:
            if t.lower() in ('--locked', '--frozen'):
                flags.append(t.lower())
            else:
                raise ValueError(f'Disallowed option for cargo fetch: {t}')
        return {'manager': 'cargo', 'action': 'fetch', 'packages': [], 'req_files': [], 'flags': flags, 'python_version': None}

    if first == 'go':
        if len(tokens) < 3 or tokens[1].lower() != 'mod' or tokens[2].lower() != 'download':
            raise ValueError('Only `go mod download [all|<module>@<ver>]` is allowed on host (run go build/test inside offline sandbox).')
        mods = []
        for t in tokens[3:]:
            if t == 'all':
                mods.append('all')
            elif t.startswith('-'):
                raise ValueError(f'Disallowed option for go mod download: {t}')
            elif GO_MOD_RE.fullmatch(t) and '..' not in t and '://' not in t:
                mods.append(t)
            else:
                raise ValueError(f'Invalid Go module specifier: {t}')
        return {'manager': 'go', 'action': 'mod_download', 'packages': mods, 'req_files': [], 'flags': [], 'python_version': None}

    if first == 'composer':
        return _parse_composer_tokens(tokens[1:])

    raise ValueError(
        f'Unsupported dependency manager "{tokens[0]}". '
        'Supported: pip, uv, npm, pnpm, yarn, mvn (dependency:resolve/go-offline/get), '
        'gradle fetch, cargo fetch, go mod download, composer.'
    )


def _parse_pip_tokens(manager, rest):
    if not rest:
        raise ValueError(f'Specify a {manager} subcommand: install, uninstall, list, show, check.')
    sub = rest[0].lower()
    tail = rest[1:]
    if sub in ('list', 'check'):
        if tail:
            raise ValueError(f'{manager} {sub} does not accept extra arguments.')
        return {'manager': manager, 'action': sub, 'packages': [], 'req_files': [], 'flags': []}
    if sub in ('show', 'uninstall'):
        pkgs = []
        for t in tail:
            if sub == 'uninstall' and t in ('-y', '--yes'):
                continue
            if t.startswith('-'):
                raise ValueError(f'Disallowed option for {manager} {sub}: {t}')
            if not PEP508_NAME_RE.fullmatch(t):
                raise ValueError(f'Invalid Python package name: {t}')
            pkgs.append(t)
        if not pkgs:
            raise ValueError(f'Specify at least one package name for {manager} {sub}.')
        return {'manager': manager, 'action': sub, 'packages': pkgs, 'req_files': [], 'flags': []}
    if sub != 'install':
        raise ValueError(f'Unsupported {manager} subcommand "{sub}". Allowed: install, uninstall, list, show, check.')

    packages = []
    req_files = []
    flags = []
    i = 0
    while i < len(tail):
        t = tail[i]
        low = t.lower()
        if t in ('-r', '--requirement'):
            if i + 1 >= len(tail):
                raise ValueError('Missing requirements file path after -r/--requirement.')
            req_files.append(tail[i + 1])
            i += 2
            continue
        if low.startswith('--requirement='):
            req_files.append(t.split('=', 1)[1])
            i += 1
            continue
        if low in ('-u', '--upgrade', '--pre', '--no-deps', '--dry-run'):
            flags.append('--upgrade' if low == '-u' else low)
            i += 1
            continue
        if low in ('-e', '--editable') or t in ('.', './') or t.startswith(('.[', './[')):
            raise ValueError(
                'Local/editable installs (-e / .) are blocked on the host to prevent arbitrary setup.py execution; '
                'install third-party wheel deps via `-r requirements.txt` or package names, then run local code in sandbox.'
            )
        if t.startswith('-'):
            raise ValueError(f'Disallowed {manager} install option: {t}')
        packages.append(_validate_pip_spec(t))
        i += 1
    if not packages and not req_files:
        raise ValueError(f'Specify at least one package or `-r <requirements.txt>` for {manager} install.')
    return {'manager': manager, 'action': 'install', 'packages': packages, 'req_files': req_files, 'flags': flags}


def _parse_node_tokens(manager, rest):
    if not rest:
        raise ValueError(f'Specify a {manager} subcommand: install, ci, add, remove/uninstall, ls.')
    sub = rest[0].lower()
    tail = rest[1:]
    if sub in ('ls', 'list'):
        if tail and tail not in (['--depth=0'], ['--depth', '0']):
            raise ValueError(f'{manager} {sub} only supports optional `--depth=0`.')
        return {'manager': manager, 'action': 'list', 'packages': [], 'req_files': [], 'flags': ['--depth=0'] if tail else []}
    if sub == 'ci':
        if manager != 'npm':
            raise ValueError('`ci` is only valid for npm (use `pnpm install --frozen-lockfile` or `yarn install --frozen-lockfile`).')
        for t in tail:
            if t.lower() not in ('--omit=dev', '--legacy-peer-deps', '--ignore-scripts'):
                raise ValueError(f'Disallowed option for npm ci: {t}')
        flags = [t.lower() for t in tail if t.lower() != '--ignore-scripts']
        return {'manager': 'npm', 'action': 'ci', 'packages': [], 'req_files': [], 'flags': flags}
    if sub in ('uninstall', 'remove', 'rm'):
        pkgs = []
        for t in tail:
            if t.startswith('-'):
                raise ValueError(f'Disallowed option for {manager} {sub}: {t}')
            pkgs.append(_validate_npm_spec(t, name_only=True))
        if not pkgs:
            raise ValueError(f'Specify at least one package name for {manager} {sub}.')
        return {'manager': manager, 'action': 'remove', 'packages': pkgs, 'req_files': [], 'flags': []}
    if sub in ('install', 'i', 'add'):
        allowed_flags = {
            '-d': '-D', '--save-dev': '--save-dev', '--dev': '--dev',
            '-e': '-E', '--save-exact': '--save-exact', '--exact': '--exact',
            '--no-save': '--no-save', '--omit=dev': '--omit=dev',
            '--legacy-peer-deps': '--legacy-peer-deps', '--frozen-lockfile': '--frozen-lockfile',
            '--ignore-scripts': None,
        }
        pkgs = []
        flags = []
        for t in tail:
            low = t.lower()
            if t == '-D':
                flags.append('-D')
                continue
            if t == '-E':
                flags.append('-E')
                continue
            if low in allowed_flags:
                mapped = allowed_flags[low]
                if mapped:
                    flags.append(mapped)
                continue
            if t.startswith('-'):
                raise ValueError(f'Disallowed option for {manager} {sub}: {t}')
            pkgs.append(_validate_npm_spec(t))
        if sub == 'add' and not pkgs:
            raise ValueError(f'Specify at least one package for {manager} add.')
        action = 'add' if (sub == 'add' or (manager in ('pnpm', 'yarn') and pkgs)) else 'install'
        return {'manager': manager, 'action': action, 'packages': pkgs, 'req_files': [], 'flags': flags}
    raise ValueError(f'Unsupported {manager} subcommand "{sub}". Allowed: install, ci, add, remove/uninstall, ls.')


def _parse_maven_tokens(rest):
    if not rest:
        raise ValueError('Specify a Maven dependency goal: `mvn dependency:resolve`, `mvn dependency:go-offline`, or `mvn dependency:get -Dartifact=group:artifact:version`.')
    goal = rest[0].lower()
    tail = rest[1:]
    if goal in ('dependency:resolve', 'dependency:go-offline', 'dependency:resolve-plugins'):
        if tail:
            raise ValueError(f'mvn {goal} does not accept extra flags (batch mode & workspace .m2 are automatic).')
        return {'manager': 'mvn', 'action': goal, 'packages': [], 'req_files': [], 'flags': [], 'python_version': None}
    if goal == 'dependency:get':
        coords = []
        for t in tail:
            if t.startswith('-Dartifact='):
                coords.append(_validate_maven_coord(t.split('=', 1)[1]))
            else:
                raise ValueError(f'mvn dependency:get only accepts `-Dartifact=groupId:artifactId:version` (got: {t}).')
        if len(coords) != 1:
            raise ValueError('mvn dependency:get requires exactly one `-Dartifact=groupId:artifactId:version`.')
        return {'manager': 'mvn', 'action': 'dependency:get', 'packages': coords, 'req_files': [], 'flags': [], 'python_version': None}
    raise ValueError(
        f'Unsupported Maven goal "{rest[0]}". '
        'Only dependency download goals (dependency:resolve, dependency:go-offline, dependency:get) are allowed on host.'
    )


def _parse_gradle_tokens(rest):
    if not rest or rest[0].lower() != 'fetch':
        raise ValueError(
            'Executing build.gradle / gradlew unsandboxed on the host is blocked for security; '
            'use `gradle fetch <group:artifact:version>...` or `gradle fetch --catalog` (parses gradle/libs.versions.toml into workspace .m2) '
            'and run `gradle --offline` inside the kernel sandbox.'
        )
    tail = rest[1:]
    if not tail:
        raise ValueError('Specify `--catalog` or one or more `groupId:artifactId:version` coordinates for `gradle fetch`.')
    if tail == ['--catalog']:
        return {'manager': 'gradle', 'action': 'fetch_catalog', 'packages': [], 'req_files': [], 'flags': [], 'python_version': None}
    coords = []
    for t in tail:
        if t.startswith('-'):
            raise ValueError(f'Disallowed option for gradle fetch: {t}')
        coords.append(_validate_maven_coord(t))
    if len(coords) > 64:
        raise ValueError('gradle fetch supports at most 64 coordinates per call.')
    return {'manager': 'gradle', 'action': 'fetch_coords', 'packages': coords, 'req_files': [], 'flags': [], 'python_version': None}


def _parse_composer_tokens(rest):
    if not rest:
        raise ValueError('Specify a Composer subcommand: install, require, remove, show.')
    sub = rest[0].lower()
    tail = rest[1:]
    if sub == 'show':
        if tail:
            raise ValueError('composer show does not accept extra arguments.')
        return {'manager': 'composer', 'action': 'show', 'packages': [], 'req_files': [], 'flags': [], 'python_version': None}
    if sub == 'install':
        flags = []
        for t in tail:
            if t.lower() in ('--no-dev', '--prefer-dist', '--no-scripts', '--no-plugins'):
                if t.lower() in ('--no-dev', '--prefer-dist'):
                    flags.append(t.lower())
            else:
                raise ValueError(f'Disallowed option for composer install: {t}')
        return {'manager': 'composer', 'action': 'install', 'packages': [], 'req_files': [], 'flags': flags, 'python_version': None}
    if sub in ('require', 'remove'):
        pkgs = []
        flags = []
        for t in tail:
            if t.lower() == '--dev':
                flags.append('--dev')
            elif t.startswith('-'):
                raise ValueError(f'Disallowed option for composer {sub}: {t}')
            else:
                pkgs.append(_validate_composer_spec(t, name_only=(sub == 'remove')))
        if not pkgs:
            raise ValueError(f'Specify at least one package for composer {sub}.')
        return {'manager': 'composer', 'action': sub, 'packages': pkgs, 'req_files': [], 'flags': flags, 'python_version': None}
    raise ValueError(f'Unsupported composer subcommand "{sub}". Allowed: install, require, remove, show.')


def run_deps_locked(root, *, args=None, cmd=None, subdir=None, python_version=None, timeout_seconds=300, configured_python=''):
    """Execute a validated, zero-host-RCE dependency command strictly inside `root` (caller holds workspace lock)."""
    if type(timeout_seconds) is not int or not (10 <= timeout_seconds <= 1800):
        raise ValueError('timeout_seconds must be an integer between 10 and 1800.')
    plan = parse_deps_command(args=args, cmd=cmd, python_version=python_version)
    root_res = pathlib.Path(root).resolve()
    target_dir = _check_safe_path_inside(root_res, subdir) if subdir else root_res
    if not target_dir.is_dir():
        raise ValueError('Target subdir does not exist inside workspace.')

    mgr = plan['manager']
    action = plan['action']
    want_py = plan.get('python_version')
    prof = get_active_device_profile() or {}
    tz_val = str(prof.get('timezone') or 'UTC')
    creation = 0x08000000 if os.name == 'nt' else 0

    with tempfile.TemporaryDirectory(prefix='gpumcp-deps-') as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        empty_rc = tmp_path / 'empty.rc'
        empty_rc.write_text('', encoding='utf-8')

        if mgr == 'gradle':
            coords = _parse_gradle_version_catalog(target_dir) if action == 'fetch_catalog' else plan['packages']
            fetched = _download_maven_central_coords(root_res, coords, timeout=timeout_seconds)
            return {
                'manager': 'gradle',
                'action': action,
                'exit_code': 0,
                'stdout': '\n'.join(f'fetched {item}' for item in fetched),
                'stderr': '',
                'truncated': False,
            }

        venv_dir = None
        if mgr in ('pip', 'uv'):
            for pdir in (target_dir, root_res):
                for bad_pip in FORBIDDEN_PIP_CONFIGS:
                    if (pdir / bad_pip).exists() or (pdir / bad_pip).is_symlink():
                        raise ValueError(f'Workspace config "{bad_pip}" is blocked during host dependency installation.')

            resolved_reqs = []
            for rf in plan['req_files']:
                if rf.startswith(('/', '\\', '~')) or re.match(r'^[a-zA-Z]:', rf):
                    raise ValueError('Absolute requirements file paths are not allowed.')
                try:
                    rel_from_root = (target_dir / rf).resolve().relative_to(root_res).as_posix()
                except ValueError:
                    raise ValueError('Requirements file escapes workspace boundary.') from None
                abs_rf = _check_safe_path_inside(root_res, rel_from_root)
                _audit_requirements_file(root_res, abs_rf)
                resolved_reqs.append(str(abs_rf))

            base_py = _resolve_base_python(configured_python, python_version=want_py)
            recreate = action == 'venv' and '--clear' in plan['flags']
            venv_py = _ensure_workspace_venv(root_res, base_py, configured_python=configured_python, recreate=recreate)
            venv_dir = root_res / '.venv'
            if action == 'venv':
                ver_str = _probe_python_minor(base_py) or (want_py or '')
                return {
                    'manager': mgr,
                    'action': 'venv',
                    'exit_code': 0,
                    'venv_ready': True,
                    'python_version': ver_str,
                    'stdout': f'Workspace .venv ready (Python {ver_str}).',
                    'stderr': '',
                    'truncated': False,
                }

            # Resolve the actual base Python that owns this existing .venv (e.g. Python 3.11 for a 3.11 .venv).
            cfg_home = ''
            for ln in (venv_dir / 'pyvenv.cfg').read_text(encoding='utf-8', errors='replace').splitlines():
                if '=' in ln and ln.split('=', 1)[0].strip().lower() == 'home':
                    cfg_home = ln.split('=', 1)[1].strip()
                    break
            venv_base_py = base_py
            if cfg_home:
                cand_bp = pathlib.Path(cfg_home) / ('python.exe' if os.name == 'nt' else 'python3')
                if not cand_bp.is_file() and os.name != 'nt':
                    cand_bp = pathlib.Path(cfg_home) / 'python'
                if cand_bp.is_file():
                    venv_base_py = cand_bp.resolve()

            env = {k: v for k, v in os.environ.items()
                   if not k.upper().startswith(('PIP_', 'UV_', 'PYTHON', 'VIRTUAL_ENV', 'GIT_'))}
            env.update({
                'TZ': tz_val,
                'LC_ALL': 'C',
                'PIP_NO_INPUT': '1',
                'PIP_DISABLE_PIP_VERSION_CHECK': '1',
                'PIP_CONFIG_FILE': os.devnull,
                'UV_NO_CONFIG': '1',
                'UV_LINK_MODE': 'copy',
                'UV_PYTHON_DOWNLOADS': 'never',
                'UV_PROJECT_ENVIRONMENT': str(venv_dir),
                'UV_PYTHON': str(venv_base_py),
                'VIRTUAL_ENV': str(venv_dir),
            })

            if mgr == 'uv':
                uv_exe = shutil.which('uv')
                if not uv_exe:
                    raise ValueError('uv is not installed on this host (use `pip install ...` instead).')
                if action == 'sync':
                    _audit_pyproject_toml(root_res, target_dir)
                    full_cmd = [
                        uv_exe, 'sync', '--no-config', '--no-python-downloads',
                        '--no-install-project', '--no-build',
                        '--python', str(venv_base_py), *plan['flags'],
                    ]
                elif action == 'install':
                    full_cmd = [
                        uv_exe, 'pip', 'install', '--no-config', '--no-python-downloads',
                        '--python', str(venv_py), '--only-binary', ':all:', *plan['flags'],
                    ]
                    for rf in resolved_reqs:
                        full_cmd.extend(['-r', rf])
                    full_cmd.extend(plan['packages'])
                elif action == 'uninstall':
                    full_cmd = [uv_exe, 'pip', 'uninstall', '--no-config', '--python', str(venv_py), *plan['packages']]
                elif action == 'list':
                    full_cmd = [uv_exe, 'pip', 'list', '--no-config', '--python', str(venv_py)]
                elif action == 'show':
                    full_cmd = [uv_exe, 'pip', 'show', '--no-config', '--python', str(venv_py), *plan['packages']]
                else:
                    full_cmd = [uv_exe, 'pip', 'check', '--no-config', '--python', str(venv_py)]
            else:
                pip_runner = _find_trusted_pip_runner(venv_base_py)
                if not pip_runner:
                    raise ValueError('Trusted host pip module (__pip-runner__.py) is not installed on this host.')
                # Execute trusted host `venv_base_py -I -S` + trusted host `pip/__pip-runner__.py`:
                # NEVER executes workspace `.venv` Python binary, `site.py`, `sitecustomize.py`, or `.pth` hooks!
                pip_prefix = [str(venv_base_py), '-I', '-S', '-c', _TRUSTED_PIP_BOOT, str(venv_dir), str(venv_py), str(pip_runner)]
                if action == 'install':
                    full_cmd = [
                        *pip_prefix, 'install',
                        '--isolated', '--no-input', '--disable-pip-version-check',
                        '--only-binary=:all:', *plan['flags'],
                    ]
                    for rf in resolved_reqs:
                        full_cmd.extend(['-r', rf])
                    full_cmd.extend(plan['packages'])
                elif action == 'uninstall':
                    full_cmd = [*pip_prefix, 'uninstall', '--isolated', '--no-input', '-y', *plan['packages']]
                elif action == 'list':
                    full_cmd = [*pip_prefix, 'list', '--isolated', '--no-input']
                elif action == 'show':
                    full_cmd = [*pip_prefix, 'show', '--isolated', '--no-input', *plan['packages']]
                else:
                    full_cmd = [*pip_prefix, 'check', '--isolated', '--no-input']

        elif mgr in ('npm', 'pnpm', 'yarn'):
            _audit_node_dir(root_res, target_dir)
            base_cmd = _resolve_node_cli(mgr)
            env = {k: v for k, v in os.environ.items()
                   if not k.upper().startswith(('NPM_CONFIG_', 'YARN_', 'PNPM_', 'COREPACK_', 'GIT_'))}
            env.update({
                'TZ': tz_val,
                'LC_ALL': 'C',
                'CI': 'true',
                'NPM_CONFIG_IGNORE_SCRIPTS': 'true',
                'NPM_CONFIG_PACKAGE_IMPORT_METHOD': 'copy',
                'NPM_CONFIG_AUDIT': 'false',
                'NPM_CONFIG_FUND': 'false',
                'NPM_CONFIG_UPDATE_NOTIFIER': 'false',
                'NPM_CONFIG_USERCONFIG': str(empty_rc),
                'NPM_CONFIG_GLOBALCONFIG': str(empty_rc),
                'YARN_ENABLE_SCRIPTS': 'false',
                'COREPACK_ENABLE_STRICT': '0',
                'COREPACK_ENABLE_NETWORK': '0',
                'COREPACK_ENABLE_AUTO_PIN': '0',
                'COREPACK_ENABLE_DOWNLOAD_PROMPT': '0',
            })
            if mgr == 'npm':
                if action == 'list':
                    full_cmd = [*base_cmd, 'ls', *plan['flags'], f'--userconfig={empty_rc}', f'--globalconfig={empty_rc}']
                elif action == 'remove':
                    full_cmd = [*base_cmd, 'uninstall', '--ignore-scripts', '--no-audit', '--no-fund',
                                f'--userconfig={empty_rc}', f'--globalconfig={empty_rc}', *plan['packages']]
                elif action == 'ci':
                    full_cmd = [*base_cmd, 'ci', '--ignore-scripts', '--no-audit', '--no-fund',
                                f'--userconfig={empty_rc}', f'--globalconfig={empty_rc}', *plan['flags']]
                else:
                    full_cmd = [*base_cmd, 'install', '--ignore-scripts', '--no-audit', '--no-fund',
                                f'--userconfig={empty_rc}', f'--globalconfig={empty_rc}', *plan['flags'], *plan['packages']]
            elif mgr == 'pnpm':
                if action == 'list':
                    full_cmd = [*base_cmd, 'list', *plan['flags']]
                elif action == 'remove':
                    full_cmd = [*base_cmd, 'remove', '--ignore-scripts', *plan['packages']]
                elif action == 'add':
                    full_cmd = [*base_cmd, 'add', '--ignore-scripts', *plan['flags'], *plan['packages']]
                else:
                    full_cmd = [*base_cmd, 'install', '--ignore-scripts', *plan['flags']]
            else:
                if action == 'list':
                    full_cmd = [*base_cmd, 'list', *plan['flags']]
                elif action == 'remove':
                    full_cmd = [*base_cmd, 'remove', '--ignore-scripts', *plan['packages']]
                elif action == 'add':
                    full_cmd = [*base_cmd, 'add', '--ignore-scripts', *plan['flags'], *plan['packages']]
                else:
                    full_cmd = [*base_cmd, 'install', '--ignore-scripts', *plan['flags']]

        elif mgr == 'mvn':
            _audit_maven_dir(root_res, target_dir, require_pom=(action != 'dependency:get'))
            mvn_exe = (shutil.which('mvn.cmd') if os.name == 'nt' else None) or shutil.which('mvn')
            if not mvn_exe:
                raise ValueError('mvn (Apache Maven) is not installed on this host.')
            m2_repo = root_res / '.m2' / 'repository'
            m2_repo.mkdir(parents=True, exist_ok=True)
            empty_settings = tmp_path / 'settings.xml'
            empty_settings.write_text('<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0"/>\n', encoding='utf-8')
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('MAVEN_', 'M2_', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'GIT_'))}
            env.update({'TZ': tz_val, 'LC_ALL': 'C'})
            plugin_goal = f'{PINNED_MAVEN_DEP_PLUGIN}:{action.split(":", 1)[1]}'
            full_cmd = [
                mvn_exe, '-B', '-N', '-s', str(empty_settings), '-gs', str(empty_settings),
                f'-Dmaven.repo.local={m2_repo}', plugin_goal,
            ]
            if action == 'dependency:get':
                full_cmd.append(f'-Dartifact={plan["packages"][0]}')

        elif mgr == 'cargo':
            _audit_cargo_dir(root_res, target_dir)
            cargo_exe = shutil.which('cargo')
            if not cargo_exe:
                raise ValueError('cargo is not installed on this host.')
            cargo_home = root_res / '.cargo-cache'
            cargo_home.mkdir(exist_ok=True)
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('CARGO_', 'RUSTC_', 'RUSTFLAGS', 'GIT_'))}
            env.update({
                'TZ': tz_val,
                'LC_ALL': 'C',
                'CARGO_HOME': str(cargo_home),
                'CARGO_NET_GIT_FETCH_WITH_CLI': 'false',
            })
            full_cmd = [cargo_exe, 'fetch', *plan['flags']]

        elif mgr == 'go':
            _audit_go_dir(root_res, target_dir)
            go_exe = shutil.which('go')
            if not go_exe:
                raise ValueError('go is not installed on this host.')
            go_cache = root_res / '.gomodcache'
            go_cache.mkdir(exist_ok=True)
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('GO', 'CGO_', 'GIT_'))}
            env.update({
                'TZ': tz_val,
                'LC_ALL': 'C',
                'GOMODCACHE': str(go_cache),
                'GOPATH': str(tmp_path / 'gopath'),
                'GOCACHE': str(tmp_path / 'gocache'),
                'GOWORK': 'off',
                'GOENV': 'off',
                'GOPROXY': 'https://proxy.golang.org',
                'GOSUMDB': 'sum.golang.org',
                'GOPRIVATE': '',
                'GONOPROXY': '',
                'GOINSECURE': '',
                'CGO_ENABLED': '0',
                'GOTOOLCHAIN': 'local',
            })
            full_cmd = [go_exe, 'mod', 'download', *plan['packages']]

        elif mgr == 'composer':
            _audit_composer_dir(target_dir)
            comp_exe = (shutil.which('composer.bat') if os.name == 'nt' else None) or shutil.which('composer')
            if not comp_exe:
                raise ValueError('composer is not installed on this host.')
            comp_cmd = [comp_exe]
            if os.name == 'nt' and comp_exe.lower().endswith(('.bat', '.cmd')):
                php_exe = shutil.which('php')
                phar = pathlib.Path(comp_exe).resolve().with_name('composer.phar')
                if php_exe and phar.is_file():
                    comp_cmd = [str(pathlib.Path(php_exe).resolve()), str(phar)]
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('COMPOSER_', 'GIT_'))}
            env.update({
                'TZ': tz_val,
                'LC_ALL': 'C',
                'COMPOSER_HOME': str(tmp_path / 'composer_home'),
                'COMPOSER_DISABLE_NETWORK': '0',
                'COMPOSER_ALLOW_SUPERUSER': '0',
            })
            if action == 'show':
                full_cmd = [*comp_cmd, 'show', '--no-interaction', '--no-plugins']
            elif action == 'install':
                full_cmd = [*comp_cmd, 'install', '--no-interaction', '--no-scripts', '--no-plugins', *plan['flags']]
            elif action == 'require':
                full_cmd = [*comp_cmd, 'require', '--no-interaction', '--no-scripts', '--no-plugins', *plan['flags'], *plan['packages']]
            else:
                full_cmd = [*comp_cmd, 'remove', '--no-interaction', '--no-scripts', '--no-plugins', *plan['flags'], *plan['packages']]
        else:
            raise ValueError(f'Unsupported dependency manager: {mgr}')

        # Defense-in-depth on Windows: reject cmd.exe batch metacharacters on ALL args if invoking any .cmd/.bat wrapper.
        if os.name == 'nt' and str(full_cmd[0]).lower().endswith(('.cmd', '.bat')):
            for arg in full_cmd[1:]:
                if STRICT_CMD_BAT_RE.search(str(arg)):
                    raise ValueError(f'Argument contains characters unsafe for Windows batch wrapper: {arg!r}')

        try:
            proc = subprocess.run(
                full_cmd, cwd=target_dir, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, encoding='utf-8', errors='replace',
                timeout=timeout_seconds, creationflags=creation,
            )
        except subprocess.TimeoutExpired:
            raise ValueError(f'{mgr} {action} timed out after {timeout_seconds}s.') from None

        if venv_dir is not None and venv_dir.is_dir():
            _sanitize_workspace_venv(venv_dir)

        root_str = str(root_res)
        root_posix = root_str.replace('\\', '/')
        rflags = re.IGNORECASE if os.name == 'nt' else 0

        def _scrub(txt):
            s = re.sub(re.escape(root_str), '[workspace]', txt or '', flags=rflags)
            if root_posix != root_str:
                s = re.sub(re.escape(root_posix), '[workspace]', s, flags=rflags)
            return redact_text(s)

        out_text = _scrub(proc.stdout)
        err_text = _scrub(proc.stderr)
        if proc.returncode != 0:
            msg = (err_text or out_text or f'{mgr} {action} exited with code {proc.returncode}').strip()[:1400]
            raise ValueError(f'{mgr} {action} failed (exit {proc.returncode}): {msg}')
        return {
            'manager': mgr,
            'action': action,
            'exit_code': 0,
            'venv_ready': mgr in ('pip', 'uv'),
            'stdout': out_text[-16000:],
            'stderr': err_text[-4000:],
            'truncated': len(out_text) > 16000,
        }
