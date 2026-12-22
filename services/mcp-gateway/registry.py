"""Unified single-schema MCP tool provider for MCP Harbor.

Built-in capabilities (gpu, downloads, accounts) run directly in-process as part of
Harbor's single deterministic MCP tool schema — no separate subprocesses, no per-module
stop/restart churn, and strictly sorted tool output to preserve LLM Prompt Cache hits.
Optional external stdio MCP servers can also be registered and merged into the same
deterministic sorted schema.
"""
import json
import os
from pathlib import Path
import re
import sys
import threading

import policy

SERVER_ID = re.compile(r'^[a-z][a-z0-9_-]{0,31}$')


class InProcessAdapter:
    """Standard MCP call interface backed directly by an in-process Python runtime."""

    def __init__(self, tools, dispatch_fn, reload_fn=None, runtime_getter=None):
        self.tools = list(tools)
        self._dispatch = dispatch_fn
        self._reload = reload_fn
        self._runtime_getter = runtime_getter
        self.lock = threading.RLock()

    def get_runtime(self):
        return self._runtime_getter() if self._runtime_getter else None

    def call(self, method, params):
        if method == 'tools/list':
            return {'tools': list(self.tools)}
        if method != 'tools/call':
            raise ValueError('Unsupported method')
        from servers import mcp_stdio as mcp
        tname = params.get('name', '')
        args = params.get('arguments') or {}
        if not isinstance(args, dict):
            return mcp.err_result('arguments must be an object')
        try:
            return mcp.ok_result(self._dispatch(tname, args))
        except Exception as exc:
            return mcp.err_result(exc)

    def reload(self):
        if self._reload:
            with self.lock:
                self._reload()

    def close(self):
        pass


class ServerRegistry:
    """Single-schema tool registry combining in-process core modules and optional external MCPs."""

    def __init__(self, here, root, server_factory):
        self.here = Path(here)
        self.root = Path(root) if root else Path.home() / '.private-mcp'
        self.server_factory = server_factory
        self.lock = threading.RLock()
        self.store_path = self.root / 'servers.json'
        self.svc_dir = self.root / 'services'
        self.specs = {}
        self.runtimes = {}  # module_id -> InProcessAdapter or LocalServer
        self.errors = {}
        self._init_builtins()
        self._load_external_specs()

    def _init_builtins(self):
        servers_dir = str(self.here / 'servers')
        if servers_dir not in sys.path:
            sys.path.insert(0, servers_dir)
        from servers import gpu_mcp, downloads_mcp, accounts_mcp

        builtins = [
            ('gpu', '本地项目与算力', '本地项目同步、断网测试、引擎操作与 ComfyUI 工作流',
             self.svc_dir / 'gpu.json', gpu_mcp.TOOLS, lambda p: gpu_mcp.GpuRuntime(p), True),
            ('downloads', '并行下载', '本机管理：从 VPS 拉取文件、断点续传与 SHA-256 校验（不下发给远端 Agent）',
             self.svc_dir / 'downloads.json', downloads_mcp.TOOLS, lambda p: downloads_mcp.DownloadsRuntime(p), False),
            ('accounts', '远端账号', '本机管理：巡检与切换 VPS Claude 账号（不下发给远端 Agent）',
             self.svc_dir / 'accounts.json', accounts_mcp.TOOLS, lambda p: accounts_mcp.AccountsRuntime(p), False),
        ]
        for sid, name, desc, cfg_path, tools, factory, expose_mcp in builtins:
            self.specs[sid] = {
                'id': sid,
                'name': name,
                'description': desc,
                'builtin': True,
                'expose_mcp': expose_mcp,
                'enabled': True,
                'config_file': str(cfg_path),
                'command': [],
            }
            box = {'rt': factory(cfg_path)}

            def make_dispatch(b):
                return lambda tool_name, args: b['rt'].dispatch(tool_name, args)

            def make_reload(b, f, p):
                def _reload():
                    b['rt'] = f(p)
                return _reload

            def make_getter(b):
                return lambda: b['rt']

            self.runtimes[sid] = InProcessAdapter(tools, make_dispatch(box), make_reload(box, factory, cfg_path), make_getter(box))

    def _load_external_specs(self):
        if not self.store_path.is_file():
            return
        try:
            raw = json.loads(self.store_path.read_text(encoding='utf-8-sig'))
        except ValueError:
            return
        if not isinstance(raw, list):
            return
        for item in raw:
            if not isinstance(item, dict) or item.get('builtin'):
                continue
            sid = str(item.get('id') or '')
            cmd = item.get('command')
            if not SERVER_ID.fullmatch(sid) or sid in self.specs:
                continue
            if isinstance(cmd, list) and cmd and all(isinstance(x, str) for x in cmd):
                self.specs[sid] = {
                    'id': sid,
                    'name': str(item.get('name') or sid)[:80],
                    'description': str(item.get('description') or '外部标准 MCP 服务')[:200],
                    'builtin': False,
                    'enabled': bool(item.get('enabled', True)),
                    'command': list(cmd),
                    'config_file': '',
                }

    def _save_external_specs(self):
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        out = [{'id': s['id'], 'name': s['name'], 'description': s['description'],
                'builtin': False, 'enabled': s['enabled'], 'command': s['command']}
               for s in self.specs.values() if not s['builtin']]
        tmp = self.store_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(tmp, self.store_path)

    def start_enabled(self):
        with self.lock:
            ext_ids = sorted(sid for sid, s in self.specs.items() if not s['builtin'] and s.get('enabled'))
        for sid in ext_ids:
            try:
                self.start(sid)
            except Exception as exc:
                with self.lock:
                    self.errors[sid] = str(exc)[:300]

    def start(self, sid):
        with self.lock:
            spec = self.specs.get(sid)
            if not spec:
                raise ValueError('Unknown MCP server: ' + str(sid))
            if spec['builtin'] or sid in self.runtimes:
                return
            cmd = list(spec['command'])
        try:
            proc = self.server_factory(cmd)
        except Exception as exc:
            with self.lock:
                self.errors[sid] = str(exc)[:300] or '外部 MCP 服务启动失败'
            raise ValueError(self.errors[sid]) from None
        with self.lock:
            self.runtimes[sid] = proc
            self.errors.pop(sid, None)
            spec['enabled'] = True
            self._save_external_specs()

    def stop(self, sid, persist_disabled=False):
        with self.lock:
            spec = self.specs.get(sid)
            if not spec:
                raise ValueError('Unknown MCP server: ' + str(sid))
            if spec['builtin']:
                raise ValueError('内置核心工具模块常驻在统一 Schema 中，无需单独停止；如需屏蔽请直接关闭对应工具权限。')
            proc = self.runtimes.pop(sid, None)
            if persist_disabled:
                spec['enabled'] = False
                self._save_external_specs()
        if proc:
            try:
                proc.close()
            except Exception:
                pass

    def restart(self, sid):
        with self.lock:
            spec = self.specs.get(sid)
            if not spec:
                raise ValueError('Unknown MCP server: ' + str(sid))
            if spec['builtin']:
                self.runtimes[sid].reload()
                return
        self.stop(sid, persist_disabled=False)
        self.start(sid)

    def register(self, body):
        sid = str(body.get('id') or '').strip().lower()
        if not SERVER_ID.fullmatch(sid) or sid in self.specs:
            raise ValueError('服务 ID 无效或已存在（仅允许小写字母、数字和 -_）。')
        cmd_list = body.get('command')
        if isinstance(cmd_list, list) and cmd_list and all(isinstance(x, str) and x.strip() for x in cmd_list):
            exe, args = cmd_list[0].strip(), [x.strip() for x in cmd_list[1:]]
        else:
            exe = str(body.get('program') or '').strip()
            if not exe:
                raise ValueError('请填写可执行程序路径或命令。')
            raw_args = body.get('args')
            if isinstance(raw_args, str):
                args = [line.strip() for line in raw_args.splitlines() if line.strip()]
            elif isinstance(raw_args, list) and all(isinstance(x, str) for x in raw_args):
                args = list(raw_args)
            else:
                args = []
        spec = {
            'id': sid,
            'name': str(body.get('name') or sid).strip()[:80],
            'description': str(body.get('description') or '外部标准 MCP 服务').strip()[:200],
            'builtin': False,
            'expose_mcp': True,
            'enabled': True,
            'command': [exe, *args],
            'config_file': '',
        }
        with self.lock:
            self.specs[sid] = spec
            self._save_external_specs()
        if body.get('auto_start', True):
            self.start(sid)
        return spec

    def remove(self, sid):
        with self.lock:
            spec = self.specs.get(sid)
            if not spec:
                raise ValueError('未知的 MCP 服务。')
            if spec['builtin']:
                raise ValueError('内置核心工具模块不可移除。')
        self.stop(sid, persist_disabled=False)
        with self.lock:
            self.specs.pop(sid, None)
            self.errors.pop(sid, None)
            self._save_external_specs()
        return {'removed': sid}

    def get_config(self, sid):
        with self.lock:
            spec = self.specs.get(sid)
            if not spec or not spec.get('config_file'):
                raise ValueError('该模块没有可编辑的内置配置文件。')
            path = Path(spec['config_file'])
        if sid == 'gpu':
            from servers import gpu_mcp
            cfg = gpu_mcp.load_config(path)
            return {k: v for k, v in cfg.items() if not k.startswith('_')}
        if path.is_file():
            return json.loads(path.read_text(encoding='utf-8-sig'))
        if sid == 'downloads':
            return {'download_dir': str(Path.home() / 'Downloads' / 'Harbor'),
                    'ssh_peer': '', 'ssh_port': 22, 'ssh_user': 'workspace', 'ssh_key': '', 'ssh_fingerprint': ''}
        if sid == 'accounts':
            return {'ssh_peer': '', 'ssh_port': 22, 'ssh_user': 'workspace', 'ssh_key': '', 'ssh_fingerprint': ''}
        return {}

    def save_config(self, sid, value):
        if not isinstance(value, dict):
            raise ValueError('配置必须是 JSON 对象。')
        with self.lock:
            spec = self.specs.get(sid)
            if not spec or not spec.get('config_file'):
                raise ValueError('该模块不支持内置配置保存。')
            path = Path(spec['config_file'])
            adapter = self.runtimes.get(sid)
        path.parent.mkdir(parents=True, exist_ok=True)
        clean = {k: v for k, v in value.items() if not str(k).startswith('_')}
        tmp = path.with_suffix('.tmp')
        tmp.write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(tmp, path)
        if adapter is not None:
            adapter.reload()
        return {'saved': True, 'reloaded': True}

    def call_local(self, sid, tool_name, arguments=None):
        with self.lock:
            proc = self.runtimes.get(sid)
        if not proc:
            raise ValueError(f'模块 {sid} 当前未运行。')
        return proc.call('tools/call', {'name': tool_name, 'arguments': arguments or {}})

    def collect_tools(self):
        """Collect tools in strict deterministic sorted order to preserve Prompt Cache prefix stability."""
        public_map = {}
        dispatch_map = {}
        blocked = 0
        raw_bytes = 0
        with self.lock:
            ordered_ids = sorted(
                sid for sid in self.runtimes.keys()
                if self.specs.get(sid, {}).get('expose_mcp', True)
            )
            items = [(sid, self.runtimes[sid]) for sid in ordered_ids]
        for sid, proc in items:
            sorted_tools = sorted(proc.tools, key=lambda t: str(t.get('name', '')))
            raw_bytes += len(policy.compact(sorted_tools).encode())
            for tool in sorted_tools:
                raw_name = tool.get('name', '')
                qualified = f'{sid}__{raw_name}'
                try:
                    pub = policy.public_tool({**tool, 'name': qualified})
                except (KeyError, AttributeError, TypeError, ValueError):
                    blocked += 1
                    continue
                pub['_server'] = sid
                pub['_raw_name'] = raw_name
                public_map[qualified] = pub
                dispatch_map[qualified] = (proc, raw_name, sid)
        return public_map, dispatch_map, blocked, raw_bytes

    def summary(self, rules):
        rows = []
        with self.lock:
            ordered = sorted(self.specs.values(), key=lambda s: (not s['builtin'], s['id']))
            for spec in ordered:
                sid = spec['id']
                proc = self.runtimes.get(sid)
                running = proc is not None
                tool_count = len(proc.tools) if running else 0
                prefix = sid + '__'
                open_count = sum(1 for k in rules if k.startswith(prefix))
                rows.append({
                    'id': sid,
                    'name': spec['name'],
                    'description': spec['description'],
                    'builtin': spec['builtin'],
                    'expose_mcp': spec.get('expose_mcp', True),
                    'enabled': spec['enabled'],
                    'running': running,
                    'status': 'running' if running else ('error' if sid in self.errors else 'stopped'),
                    'error': self.errors.get(sid, ''),
                    'tool_count': tool_count if spec.get('expose_mcp', True) else 0,
                    'open_count': open_count,
                    'configurable': bool(spec.get('config_file')),
                    'command': [] if spec['builtin'] else spec['command'],
                })
        return rows

    def close_all(self):
        with self.lock:
            procs = [p for sid, p in self.runtimes.items() if not self.specs.get(sid, {}).get('builtin')]
            self.runtimes.clear()
        for proc in procs:
            try:
                proc.close()
            except Exception:
                pass
