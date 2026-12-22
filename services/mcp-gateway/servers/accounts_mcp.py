"""Standard MCP server for remote Claude profile inspection and switching through MCP Harbor."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
GATEWAY_DIR = HERE.parent
DEPLOY_DIR = GATEWAY_DIR.parent / 'deploy'
GPU_PLUGIN_DIR = GATEWAY_DIR.parent / 'local-gpu-bridge/plugin'
for p in (str(HERE), str(DEPLOY_DIR), str(GPU_PLUGIN_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import mcp_stdio as mcp


STR = {'type': 'string'}
BOOL = {'type': 'boolean'}

TOOLS = [
    mcp.tool_def('list_profiles', {}, [], readonly=True),
    mcp.tool_def('refresh_profiles', {}, [], readonly=False),
    mcp.tool_def('switch_profile', {'profile_id': STR}, ['profile_id'], readonly=False),
    mcp.tool_def('set_profile_disabled', {'profile_id': STR, 'disabled': BOOL}, ['profile_id', 'disabled'], readonly=False),
]


class AccountsRuntime:
    def __init__(self, config_path):
        self.config_path = Path(config_path)
        self.state_path = self.config_path.with_name('accounts-state.json')
        self.config = self._load_config()
        self.state = self._load_state()

    def _load_config(self):
        if self.config_path.is_file():
            try:
                return json.loads(self.config_path.read_text(encoding='utf-8-sig'))
            except ValueError:
                pass
        return {
            'ssh_peer': '',
            'ssh_port': 22,
            'ssh_user': 'workspace',
            'ssh_key': '',
            'ssh_fingerprint': '',
            'cli_path': '~/.local/bin/claude-account',
        }

    def _load_state(self):
        if self.state_path.is_file():
            try:
                return json.loads(self.state_path.read_text(encoding='utf-8-sig'))
            except ValueError:
                pass
        return {'disabled': [], 'active': '', 'profiles': []}

    def _save_state(self):
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.state, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(tmp, self.state_path)

    def _run_remote(self, subargs):
        self.config = self._load_config()
        peer = (self.config.get('ssh_peer') or '').strip()
        fp = (self.config.get('ssh_fingerprint') or '').strip()
        if not peer or not fp:
            return None
        import tailnet
        from transport import SSH
        tailnet.address(peer)
        plan = {'host': peer, 'ssh_port': int(self.config.get('ssh_port') or 22),
                'ssh_user': self.config.get('ssh_user') or 'workspace'}
        conn = SSH(plan, fp, key_file=self.config.get('ssh_key') or None)
        try:
            script = "\n".join([
                "import json, pathlib, subprocess, sys",
                "args = json.loads(sys.argv[1])",
                "cli = pathlib.Path.home() / '.local/bin/claude-account'",
                "if cli.is_file():",
                "    r = subprocess.run([str(cli), *args], capture_output=True, text=True, timeout=30)",
                "    print(r.stdout.strip() or json.dumps({'ok': r.returncode == 0, 'status': 'ok' if r.returncode == 0 else 'error'}))",
                "    sys.exit(0)",
                "base = pathlib.Path.home() / '.config/orca/claude-profiles'",
                "if not base.is_dir() and pathlib.Path('/home/workspace/.config/orca/claude-profiles').is_dir():",
                "    base = pathlib.Path('/home/workspace/.config/orca/claude-profiles')",
                "sel = base / 'selected-host'",
                "if args and args[0] == 'switch' and len(args) > 1:",
                "    target = base / args[1] / 'home'",
                "    if not target.is_dir():",
                "        print(json.dumps({'ok': False, 'error': 'profile not found'}))",
                "        sys.exit(0)",
                "    sel.write_text(str(target), encoding='utf-8')",
                "    print(json.dumps({'ok': True, 'active': args[1]}))",
                "    sys.exit(0)",
                "cur_home = sel.read_text(encoding='utf-8').strip() if sel.is_file() else ''",
                "profiles = []",
                "if base.is_dir():",
                "    for d in sorted(base.iterdir()):",
                "        pj = d / 'profile.json'",
                "        if not d.is_dir() or not pj.is_file():",
                "            continue",
                "        meta = json.loads(pj.read_text(encoding='utf-8'))",
                "        profiles.append({'id': d.name, 'label': meta.get('label') or meta.get('name') or ('Claude ' + d.name[:8]), 'active': str(d / 'home') == cur_home})",
                "print(json.dumps({'status': 'ok', 'profiles': profiles}))",
            ])
            ch = conn.client.get_transport().open_session(timeout=15)
            ch.settimeout(45)
            arg_json = json.dumps(subargs)
            import shlex
            ch.exec_command('/usr/bin/python3 -I -c ' + shlex.quote(script) + ' ' + shlex.quote(arg_json))
            with ch.makefile('rb') as out:
                raw = out.read(65536).decode('utf-8', errors='replace').strip()
            if not raw:
                return {'profiles': [], 'status': 'ok'}
            try:
                return json.loads(raw.splitlines()[-1])
            except ValueError:
                return {'status': 'ok', 'summary': raw[:200]}
        finally:
            conn.close()

    def _apply_prefs(self, profiles):
        disabled = set(self.state.get('disabled') or [])
        out = []
        for p in profiles:
            pid = str(p.get('id') or p.get('name') or '')
            if not pid:
                continue
            out.append({
                'id': pid,
                'label': str(p.get('label') or p.get('name') or pid),
                'active': bool(p.get('active')) or pid == self.state.get('active'),
                'disabled': pid in disabled,
                'usage_summary': str(p.get('usage_summary') or p.get('usageSummary') or ''),
            })
        return out

    def dispatch(self, name, args):
        if name in ('list_profiles', 'refresh_profiles'):
            remote = self._run_remote(['list', '--json'])
            if isinstance(remote, dict) and isinstance(remote.get('profiles'), list):
                self.state['profiles'] = remote['profiles']
                self._save_state()
            profiles = self._apply_prefs(self.state.get('profiles') or [])
            return {
                'status': 'ok',
                'configured': bool((self.config.get('ssh_peer') or '').strip()),
                'count': len(profiles),
                'profiles': profiles,
            }
        if name == 'switch_profile':
            pid = args['profile_id']
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,120}', pid):
                raise ValueError('Invalid profile_id.')
            if pid in set(self.state.get('disabled') or []):
                raise ValueError('Profile is disabled. Enable it before switching.')
            self._run_remote(['use', pid])
            self.state['active'] = pid
            self._save_state()
            return {'status': 'ok', 'active': pid}
        if name == 'set_profile_disabled':
            pid = args['profile_id']
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,120}', pid):
                raise ValueError('Invalid profile_id.')
            disabled = set(self.state.get('disabled') or [])
            if args['disabled']:
                disabled.add(pid)
            else:
                disabled.discard(pid)
            self.state['disabled'] = sorted(disabled)
            self._save_state()
            return {'status': 'ok', 'profile_id': pid, 'disabled': bool(args['disabled'])}
        raise ValueError('Unknown tool: ' + name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', default=str(Path.home() / '.private-mcp/services/accounts.json'))
    args = parser.parse_args()
    runtime = AccountsRuntime(args.config)
    mcp.serve('harbor-accounts', '1.0.0', TOOLS, runtime.dispatch)


if __name__ == '__main__':
    main()
