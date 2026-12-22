"""Standard MCP server exposing GPU rendering, workflows, and native engines through MCP Harbor."""
import argparse
import json
import os
from pathlib import Path
import sys
import uuid

HERE = Path(__file__).resolve().parent
GATEWAY_DIR = HERE.parent
GPU_DIR = GATEWAY_DIR.parent / 'local-gpu-bridge'
for p in (str(HERE), str(GPU_DIR), str(GPU_DIR / 'plugin')):
    if p not in sys.path:
        sys.path.insert(0, p)

import mcp_stdio as mcp


STR = {'type': 'string'}
INT = {'type': 'integer'}
NUM = {'type': 'number'}
BOOL = {'type': 'boolean'}
OBJ = {'type': 'object'}
STR_LIST = {'type': 'array', 'items': STR}

TOOLS = [
    mcp.tool_def('render_status', {}, [], readonly=True),
    mcp.tool_def('list_workflows', {'query': STR, 'name': STR}, [], readonly=True),
    mcp.tool_def('run_workflow', {'workflow_id': STR, 'project_id': STR, 'parameters': OBJ, 'request_id': STR},
                 ['workflow_id'], readonly=False),
    mcp.tool_def('workflow_job_status', {'job_id': STR}, ['job_id'], readonly=True),
    mcp.tool_def('list_projects', {}, [], readonly=True),
    mcp.tool_def('project_files', {'project_id': STR, 'prefix': STR, 'offset': INT, 'limit': INT},
                 ['project_id'], readonly=True),
    mcp.tool_def('read_project_file', {'project_id': STR, 'rel_path': STR}, ['project_id', 'rel_path'], readonly=True),
    mcp.tool_def('project_git', {'project_id': STR, 'operation': {'type': 'string', 'enum': ['status', 'fetch', 'pull', 'branches', 'switch_branch']},
                                 'branch': STR, 'request_id': STR}, ['project_id'], readonly=False),
    mcp.tool_def('project_run_tests', {'project_id': STR, 'paths': STR_LIST, 'subdir': STR,
                                       'keyword': STR, 'markers': STR, 'maxfail': INT,
                                       'timeout_seconds': INT, 'verbose': BOOL, 'request_id': STR},
                 ['project_id'], readonly=False),
    mcp.tool_def('godot_capture_scene', {'project_id': STR, 'scene': STR, 'width': INT, 'height': INT,
                                         'wait_seconds': NUM, 'user_args': STR_LIST,
                                         'renderer': {'type': 'string', 'enum': ['forward_plus', 'mobile', 'gl_compatibility']},
                                         'request_id': STR}, ['project_id'], readonly=False),
    mcp.tool_def('godot_run_script', {'project_id': STR, 'script': STR, 'project_subdir': STR, 'headless': BOOL,
                                      'user_args': STR_LIST, 'output_paths': STR_LIST, 'timeout_seconds': INT,
                                      'request_id': STR}, ['project_id', 'script'], readonly=False),
    mcp.tool_def('blender_operation', {'project_id': STR, 'operation': STR, 'arguments': OBJ, 'request_id': STR},
                 ['project_id', 'operation'], readonly=False),
    mcp.tool_def('blender_tasks', {'project_id': STR}, [], readonly=True),
    mcp.tool_def('blender_cancel', {'job_id': STR}, ['job_id'], readonly=False),
    mcp.tool_def('blender_stop', {'project_id': STR}, [], readonly=False),
    mcp.tool_def('unity_start', {'project_id': STR, 'project_subdir': STR}, ['project_id'], readonly=False),
    mcp.tool_def('unity_state', {'project_id': STR}, ['project_id'], readonly=True),
    mcp.tool_def('unity_stop', {'project_id': STR}, ['project_id'], readonly=False),
    mcp.tool_def('unreal_start', {'project_id': STR, 'project_subdir': STR, 'uproject': STR, 'render_offscreen': BOOL}, ['project_id'], readonly=False),
    mcp.tool_def('unreal_state', {'project_id': STR}, ['project_id'], readonly=True),
    mcp.tool_def('unreal_stop', {'project_id': STR}, ['project_id'], readonly=False),
    mcp.tool_def('unreal_tools', {'project_id': STR, 'query': STR, 'name': STR, 'full': BOOL}, ['project_id'], readonly=True),
    mcp.tool_def('unreal_call', {'project_id': STR, 'name': STR, 'arguments': OBJ}, ['project_id', 'name'], readonly=False),
    mcp.tool_def('vroid_tools', {}, [], readonly=True),
    mcp.tool_def('vroid_operation', {'project_id': STR, 'operation': STR, 'arguments': OBJ},
                 ['project_id', 'operation'], readonly=False),
    mcp.tool_def('vroid_stop', {'project_id': STR}, ['project_id'], readonly=False),
    mcp.tool_def('native_job_status', {'job_id': STR}, ['job_id'], readonly=True),
]


def load_config(config_path):
    path = Path(config_path)
    if path.is_file():
        cfg = json.loads(path.read_text(encoding='utf-8-sig'))
    else:
        cfg = {}
        # Seed read-only defaults from an existing LocalGpuBridge config if present,
        # without ever taking its lock or mutating its data directory.
        legacy = Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData/Local') / 'LocalGpuBridge/config.json'
        if legacy.is_file():
            try:
                old = json.loads(legacy.read_text(encoding='utf-8-sig'))
                cfg['comfy_url'] = old.get('comfy_url', 'http://127.0.0.1:8188')
                cfg['workflow_dirs'] = list(old.get('workflow_dirs') or [])
                cfg['native'] = dict(old.get('native') or {})
            except Exception:
                pass
    data_dir = Path(cfg.get('data_dir') or (path.parent / 'gpu-data'))
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg['data_dir'] = str(data_dir)
    cfg.setdefault('comfy_url', 'http://127.0.0.1:8188')
    cfg.setdefault('native', {})
    cfg['_config_file'] = str(path.resolve())
    return cfg


class GpuRuntime:
    def __init__(self, config_path):
        self.config_path = Path(config_path)
        self.config = load_config(config_path)
        from native_control import NativeControl
        from workflow_library import WorkflowLibrary
        from bridge import ComfyAdapter
        self.native = NativeControl(self.config, save_config=self.save_config)
        self.comfy = ComfyAdapter(self.config['comfy_url'])
        self.library = WorkflowLibrary(self.config.get('workflow_dirs', []), self.comfy)

    def save_config(self):
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        out = {k: v for k, v in self.config.items() if not k.startswith('_')}
        tmp = self.config_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding='utf-8')
        os.replace(tmp, self.config_path)

    def dispatch(self, name, args):
        if name == 'render_status':
            st = self.native.status(local=False)
            try:
                comfy = self.comfy.status()
            except Exception:
                comfy = {'online': False}
            return {'status': 'ok', 'comfy': comfy, **st}
        if name == 'list_workflows':
            from bridge import validate_workflow
            items = {}
            wf_dir = Path(self.config['data_dir']) / 'workflows'
            if wf_dir.is_dir():
                for f in sorted(wf_dir.glob('*.json')):
                    try:
                        w = validate_workflow(json.loads(f.read_text(encoding='utf-8-sig')))
                        items[w['id']] = {'id': w['id'], 'name': w.get('name', w['id']),
                                          'description': w.get('description', ''),
                                          'parameters': w.get('parameters', {}), 'source': 'imported'}
                    except Exception:
                        pass
            for w in self.library.workflows():
                items.setdefault(w['id'], {'id': w['id'], 'name': w.get('name', w['id']),
                                           'description': w.get('description', ''),
                                           'parameters': w.get('parameters', {}), 'source': w.get('source', 'library')})
            rows = list(items.values())
            q = (args.get('query') or '').strip().lower()
            exact = args.get('name')
            if exact:
                rows = [w for w in rows if w.get('id') == exact]
            elif q:
                rows = [w for w in rows if q in (w.get('id', '') + ' ' + w.get('name', '')).lower()]
            return {'status': 'ok', 'count': len(rows), 'workflows': rows[:50]}
        if name == 'run_workflow':
            from bridge import apply_parameters, validate_workflow
            wid = args['workflow_id']
            wf = None
            wf_file = Path(self.config['data_dir']) / 'workflows' / (wid + '.json')
            if wf_file.is_file():
                wf = validate_workflow(json.loads(wf_file.read_text(encoding='utf-8-sig')))
            else:
                wf = next((w for w in self.library.workflows() if w.get('id') == wid), None)
            if not wf:
                raise ValueError('Unknown workflow: ' + wid)
            prompt = apply_parameters(wf, args.get('parameters') or {})
            pid = self.comfy.submit(prompt, 'harbor-' + uuid.uuid4().hex[:12])
            return {'status': 'queued', 'job_id': pid}
        if name == 'workflow_job_status':
            history = self.comfy.request('/history/' + args['job_id'])
            return {'status': 'ok', 'job_id': args['job_id'], 'found': args['job_id'] in history}
        if name == 'list_projects':
            projs = self.native.projects(local=False)
            return {'status': 'ok', 'count': len(projs), 'projects': projs}
        if name == 'project_files':
            return self.native.files(args['project_id'], args.get('prefix', ''),
                                     args.get('offset', 0), args.get('limit', 200))
        if name == 'read_project_file':
            return self.native.read_file(args['project_id'], args['rel_path'])
        if name == 'project_git':
            op = args.get('operation', 'status')
            if op == 'status':
                return self.native.project_git(args['project_id'], 'status')
            if op in ('branches', 'switch_branch'):
                return self.native.remote_git_branch(op, args['project_id'], args.get('branch'))
            req_id = args.get('request_id') or uuid.uuid4().hex
            return self.native.queue({'project_id': args['project_id'], 'engine': 'git',
                                      'operation': op, 'arguments': {}, 'request_id': req_id})
        if name == 'project_run_tests':
            req_id = args.get('request_id') or uuid.uuid4().hex
            payload = {k: v for k, v in args.items() if k not in ('project_id', 'request_id')}
            return self.native.queue({'project_id': args['project_id'], 'engine': 'test',
                                      'operation': 'pytest', 'arguments': payload, 'request_id': req_id})
        if name == 'godot_capture_scene':
            req_id = args.get('request_id') or uuid.uuid4().hex
            payload = {k: v for k, v in args.items() if k not in ('project_id', 'request_id')}
            return self.native.queue({'project_id': args['project_id'], 'engine': 'godot',
                                      'operation': 'capture', 'arguments': payload, 'request_id': req_id})
        if name == 'godot_run_script':
            req_id = args.get('request_id') or uuid.uuid4().hex
            payload = {k: v for k, v in args.items() if k not in ('project_id', 'request_id')}
            return self.native.queue({'project_id': args['project_id'], 'engine': 'godot',
                                      'operation': 'script', 'arguments': payload, 'request_id': req_id})
        if name == 'blender_operation':
            req_id = args.get('request_id') or uuid.uuid4().hex
            return self.native.queue({'project_id': args['project_id'], 'engine': 'blender',
                                      'operation': args['operation'], 'arguments': args.get('arguments') or {},
                                      'request_id': req_id})
        if name == 'blender_tasks':
            return self.native.blender_tasks(args.get('project_id'))
        if name == 'blender_cancel':
            return self.native.cancel_blender(args['job_id'])
        if name == 'blender_stop':
            return self.native.stop_blender(args.get('project_id'))
        if name == 'unity_start':
            return self.native.unity.start(args['project_id'], project_subdir=args.get('project_subdir'))
        if name == 'unity_state':
            return self.native.unity.editor_state(args['project_id'])
        if name == 'unity_stop':
            return self.native.unity.stop(args['project_id'])
        if name == 'unreal_start':
            return self.native.unreal.start(args['project_id'], project_subdir=args.get('project_subdir'), uproject=args.get('uproject'), render_offscreen=bool(args.get('render_offscreen', False)))
        if name == 'unreal_state':
            return self.native.unreal.state(args['project_id'])
        if name == 'unreal_stop':
            return self.native.unreal.stop(args['project_id'])
        if name == 'unreal_tools':
            return self.native.unreal.tools(args['project_id'], query=args.get('query'), name=args.get('name'), full=bool(args.get('full', False)))
        if name == 'unreal_call':
            return self.native.unreal.call(args['project_id'], args['name'], args.get('arguments') or {})
        if name == 'vroid_tools':
            return self.native.vroid.tools()
        if name == 'vroid_operation':
            return self.native.vroid.operate(args['project_id'], args['operation'], args.get('arguments') or {})
        if name == 'vroid_stop':
            return self.native.vroid.stop(args['project_id'])
        if name == 'native_job_status':
            return self.native.job_status(args['job_id'])
        raise ValueError('Unknown tool: ' + name)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--config', default=str(Path.home() / '.private-mcp/services/gpu.json'))
    args = parser.parse_args()
    runtime = GpuRuntime(args.config)
    mcp.serve('harbor-gpu', '1.0.0', TOOLS, runtime.dispatch)


if __name__ == '__main__':
    main()
