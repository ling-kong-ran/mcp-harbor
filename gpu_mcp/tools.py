"""Token-efficient MCP tool registry with Progressive On-Demand Discovery (compact default).

Design:
- Any workspace can freely use all 6 GPU engines (ComfyUI, Unreal 5.8, Godot, Blender, Unity, VRoid) + cross-platform kernel `sandbox`
  within the exact same session — projects do NOT artificially restrict engines.
- Default `mode="compact"` exposes ONLY 5 stable top-level tools (~650 tokens total, ~80% smaller
  than dumping 28 engine schemas upfront):
    1. `gpu_help`       — check engine availability OR lazily load exact actions & schemas for 1 engine
    2. `gpu_run`        — run any action on any enabled engine (`engine`, `action`, `project_id?`, `arguments?`)
    3. `gpu_job`        — `status` / `wait` / `cancel` async jobs
    4. `gpu_workspace`  — `list` / `create_scratch` / `files` / `read` / `write` / `extract`
    5. `gpu_artifact`   — inspect artifact metadata or return stripped PNG inline preview
- Optional `mode="flat"` (e.g. `/mcp?mode=flat&modules=godot,comfyui`) is still available if a
  single-purpose subagent explicitly wants direct flat tool definitions for specific modules.
- `?project=<id>` simply sets the default `project_id` for convenience without blocking any engine.
- Tool arrays and property keys are strictly sorted alphabetically for 100% Prompt Cache stability.
"""
import base64
import json

from gpu_mcp import ALL_MODULES, WORKSPACE_MODULES
from gpu_mcp.privacy import redact_json, redact_text, strip_png_base64

ASYNC_MODULES = frozenset({'comfyui', 'godot', 'blender', 'sandbox'})

STR = {'type': 'string'}
INT = {'type': 'integer'}
NUM = {'type': 'number'}
BOOL = {'type': 'boolean'}
OBJ = {'type': 'object'}
STR_LIST = {'type': 'array', 'items': STR}


def _t(name, description, props=None, req=None, *, readonly=True, destructive=False):
    clean_props = {k: v for k, v in sorted((props or {}).items())}
    return {
        'name': name,
        'description': description,
        'inputSchema': {
            'type': 'object',
            'properties': clean_props,
            'required': sorted(req or []),
            'additionalProperties': False,
        },
        'annotations': {
            'readOnlyHint': bool(readonly),
            'destructiveHint': bool(destructive),
            'openWorldHint': False,
        },
    }


# On-demand detailed action catalogs returned ONLY when the agent calls `gpu_help(engine=...)`.
ENGINE_DOCS = {
    'comfyui': {
        'summary': 'ComfyUI workflows (images, video, audio, TTS). Async jobs return job_id -> poll via gpu_job(action="wait").',
        'actions': {
            'workflows': {'description': 'Search workflows or fetch exact parameter schema for one workflow.', 'arguments': {'query': 'str?', 'name': 'str?', 'full': 'bool?'}},
            'run': {'description': 'Queue workflow asynchronously (returns job_id).', 'arguments': {'workflow_id': 'str (required)', 'parameters': 'object?', 'request_id': '32-hex?'}},
            'upload': {'description': 'Upload small base64 input (<=12 MB); for larger files use gpu_transfer(action="upload_comfy").', 'arguments': {'filename': 'str (required)', 'content_base64': 'str (required)'}},
        },
    },
    'unreal': {
        'summary': 'Unreal Engine 5.8 Editor + official Streamable HTTP MCP.',
        'actions': {
            'start': {'description': 'Start managed UE 5.8 Editor with official MCP server.', 'arguments': {'project_subdir': 'str?', 'uproject': 'str?', 'render_offscreen': 'bool?'}},
            'state': {'description': 'Check whether UE 5.8 Editor & MCP server are ready.', 'arguments': {}},
            'stop': {'description': 'Stop managed UE 5.8 Editor (save assets first).', 'arguments': {}},
            'tools': {'description': 'Search official UE 5.8 MCP tools (query/name/full/refresh).', 'arguments': {'query': 'str?', 'name': 'str?', 'full': 'bool?', 'refresh': 'bool?'}},
            'call': {'description': 'Invoke an official UE 5.8 MCP tool discovered via action="tools".', 'arguments': {'name': 'str (required)', 'arguments': 'object?'}},
        },
    },
    'godot': {
        'summary': 'Godot GPU scene capture & project GDScript execution (async -> gpu_job).',
        'actions': {
            'capture': {'description': 'Render a .tscn scene on GPU and save stripped PNG artifact.', 'arguments': {'scene': 'str (default scenes/main.tscn)', 'width': 'int (64..4096)', 'height': 'int (64..4096)', 'wait_seconds': 'num (0.1..60)', 'renderer': 'forward_plus|mobile|gl_compatibility', 'project_subdir': 'str?', 'user_args': 'str[]?'}},
            'run_script': {'description': 'Run a project .gd script (requires allow_scripts) and collect output_paths artifacts.', 'arguments': {'script': 'str (required)', 'project_subdir': 'str?', 'headless': 'bool?', 'user_args': 'str[]?', 'output_paths': 'str[]?', 'timeout_seconds': 'int (10..3600)?'}},
        },
    },
    'blender': {
        'summary': 'Managed persistent Blender daemon (Cycles/EEVEE GPU render, modeling, GLB/OBJ/VRM, Python scripts, batch; async -> gpu_job).',
        'actions': {
            'run': {
                'description': 'Queue a Blender operation (returns job_id).',
                'arguments': {
                    'operation': 'scene_info|open|save|import_asset|export_asset|create_primitive|set_transform|set_material|set_camera|delete_object|render|viewport_capture|execute_code|run_script|batch (required)',
                    'arguments': 'object matching the chosen operation (see operations below)',
                },
                'operations': {
                    'scene_info': {},
                    'open': {'path': 'str (.blend, required)'},
                    'save': {'path': 'str (.blend, required)', 'replace': 'bool?'},
                    'import_asset': {'path': 'str (.glb/.gltf/.obj/.ply/.stl/.vrm, required)'},
                    'export_asset': {'path': 'str (.glb/.obj/.vrm, required)', 'replace': 'bool?'},
                    'create_primitive': {'kind': 'cube|sphere|plane|cylinder|cone|torus|monkey (required)', 'name': 'str?', 'location': '[x,y,z]?', 'rotation': '[x,y,z]?', 'scale': '[x,y,z]?'},
                    'set_transform': {'name': 'str (required)', 'location': '[x,y,z]?', 'rotation': '[x,y,z]?', 'scale': '[x,y,z]?'},
                    'set_material': {'name': 'str (required)', 'color': '[r,g,b,a] 0..1 (required)', 'roughness': 'num?', 'metallic': 'num?'},
                    'set_camera': {'location': '[x,y,z] (required)', 'target': '[x,y,z]?', 'lens': 'num?'},
                    'delete_object': {'name': 'str (required)'},
                    'render': {'engine': 'cycles|eevee?', 'width': 'int (64..4096)?', 'height': 'int (64..4096)?', 'samples': 'int (1..512)?'},
                    'viewport_capture': {'width': 'int (64..4096)?', 'height': 'int (64..4096)?'},
                    'execute_code': {'code': 'str (required)', 'parameters': 'object?', 'timeout_seconds': 'int (10..7200)?', 'output_paths': 'str[]?'},
                    'run_script': {'path': 'str (.py, required)', 'user_args': 'str[]?', 'parameters': 'object?', 'timeout_seconds': 'int (10..7200)?', 'output_paths': 'str[]?'},
                    'batch': {'steps': '[{operation, arguments?}] (1..32, required)', 'continue_on_error': 'bool?', 'timeout_seconds': 'int (10..7200)?'},
                },
            },
            'tasks': {'description': 'List recent Blender jobs.', 'arguments': {}},
            'cancel': {'description': 'Cancel a Blender job.', 'arguments': {'job_id': 'str (required)'}},
            'stop': {'description': 'Stop managed Blender process for this workspace.', 'arguments': {}},
        },
    },
    'unity': {
        'summary': 'Managed Unity Editor (-automated) + official Unity CLI MCP & console/test/build/package commands.',
        'actions': {
            'start': {'description': 'Start managed Unity Editor.', 'arguments': {'project_subdir': 'str?'}},
            'state': {'description': 'Read Pipeline health, dialog state, and C# compile errors.', 'arguments': {}},
            'recover': {'description': 'Restart Unity Editor when blocked by a dialog.', 'arguments': {'discard_changes': 'true (required)'}},
            'stop': {'description': 'Stop managed Unity Editor.', 'arguments': {}},
            'tools': {'description': 'Search Unity MCP & CLI tools (query/name/full/refresh).', 'arguments': {'query': 'str?', 'name': 'str?', 'full': 'bool?', 'refresh': 'bool?'}},
            'call': {'description': 'Invoke a Unity tool discovered via action="tools".', 'arguments': {'name': 'str (required)', 'arguments': 'object?'}},
        },
    },
    'vroid': {
        'summary': 'Managed VRoid Studio character editing, inline stripped PNG previews, and VRM export.',
        'actions': {
            'tools': {'description': 'List supported VRoid operations, fields, and workflow.', 'arguments': {}},
            'call': {'description': 'Run a VRoid operation (state, create, open, presets, set_param, camera, screenshot, save, export_vrm, set_vrm_license, main_menu).', 'arguments': {'operation': 'str (required)', 'arguments': 'object?'}},
            'stop': {'description': 'Stop managed VRoid Studio.', 'arguments': {'discard_changes': 'true (required)'}},
        },
    },
    'sandbox': {
        'summary': 'Cross-platform OS kernel sandbox (zero network, directory-confined): run tests or arbitrary Python/Shell scripts in workspaces or server-approved dirs (async -> gpu_job).',
        'actions': {
            'info': {'description': 'Inspect kernel sandbox readiness and available runtimes (python/shell).', 'arguments': {}},
            'run': {
                'description': 'Run a simple command (e.g. cmd="pytest -q" or cmd="python train.py") OR explicit code/script/module inside OS kernel isolation.',
                'arguments': {
                    'cmd': 'str (recommended shorthand, e.g. "pytest -q", "python tests/run.py", "python -m unittest", or shell command; mutually exclusive with code/script/module)',
                    'runtime': 'python|shell (default python; auto-detected when using cmd)',
                    'code': 'str (<= 256 KB inline Python or Shell code)',
                    'script': 'str (workspace-relative .py/.ps1/.sh)',
                    'module': 'str (Python -m module, e.g. pytest or unittest)',
                    'args': 'str[]? (<= 128 args)',
                    'subdir': 'str? (workspace-relative working dir)',
                    'output_paths': 'str[]? (<= 32 relative files/folders to collect as artifacts)',
                    'env': 'object? (<= 32 clean user env vars)',
                    'timeout_seconds': 'int (5..3600, default 300)?',
                },
            },
        },
    },
}

WORKSPACE_DOC = {
    'list': {},
    'files': {'prefix': 'str?', 'offset': 'int?', 'limit': 'int (1..500)?'},
    'read': {'path': 'str (required)'},
    'write': {'files': '[{path, content}] (1..20 UTF-8 files <= 256 KB each, required)'},
    'extract': {'archive_path': 'str (required)', 'destination': 'str (required)', 'strip_components': 'int (0..8)?', 'expected_sha256': '64-hex?'},
    'git': {'cmd': 'str (e.g. "status -s", "pull --ff-only", "checkout main", "commit -m msg", "push")', 'args': 'str[] (alternative to cmd)', 'timeout_seconds': 'int (5..600)?'},
    'git_pull': {'remote': 'str (default origin)?', 'branch': 'str?'},
    'deps': {
        'cmd': 'str (e.g. "pip install -r requirements-dev.txt", "py -3.11 -m venv .venv", "uv pip install pytest", "npm ci", "pnpm install", "yarn install", "mvn dependency:resolve", "gradle fetch --catalog", "cargo fetch", "go mod download", "composer install")',
        'args': 'str[] (alternative to cmd)',
        'subdir': 'str? (workspace-relative subdir)',
        'python_version': 'str? (e.g. "3.11" for Python .venv)',
        'timeout_seconds': 'int (10..1800, default 300)?',
    },
    'delete': {},
}


def _require_keys(obj, keys, ctx):
    missing = [k for k in keys if k not in obj or obj[k] is None]
    if missing:
        raise ValueError(f'Missing required {ctx} parameter(s): {", ".join(missing)}')


def _validate_tool_args(schema, args):
    props = schema.get('properties') or {}
    req = schema.get('required') or []
    allowed_keys = set(props)
    if 'workspace_id' in allowed_keys:
        allowed_keys.add('project_id')  # deprecated alias
    extra = sorted(set(args) - allowed_keys)
    if schema.get('additionalProperties') is False and extra:
        raise ValueError(f'Unexpected parameter(s): {", ".join(extra)}')
    missing = [k for k in req if k not in args or args[k] is None]
    if missing:
        raise ValueError(f'Missing required parameter(s): {", ".join(missing)}')
    for k, v in args.items():
        if v is None:
            continue
        pspec = props.get(k)
        if not pspec:
            continue
        ptype = pspec.get('type')
        if ptype == 'string' and not isinstance(v, str):
            raise ValueError(f'Parameter "{k}" must be a string.')
        elif ptype == 'integer' and type(v) is not int:
            raise ValueError(f'Parameter "{k}" must be an integer.')
        elif ptype == 'number' and type(v) not in (int, float):
            raise ValueError(f'Parameter "{k}" must be a number.')
        elif ptype == 'boolean' and type(v) is not bool:
            raise ValueError(f'Parameter "{k}" must be a boolean.')
        elif ptype == 'object' and not isinstance(v, dict):
            raise ValueError(f'Parameter "{k}" must be a JSON object.')
        elif ptype == 'array' and not isinstance(v, list):
            raise ValueError(f'Parameter "{k}" must be an array.')
        if 'enum' in pspec and v not in pspec['enum']:
            raise ValueError(f'Invalid value for "{k}"; allowed: {", ".join(str(x) for x in pspec["enum"])}')


def resolve_scope(runtime, peer, *, requested_modules=None, requested_workspace=None, mode='compact'):
    """Resolve effective (active_modules, default_workspace_id, mode).

    The server requires zero pre-registered projects: workspaces are auto-provisioned
    under `<data_dir>/workspaces/<peer_id>/<workspace_id>` on first use, and every
    workspace can freely use all engines enabled on the peer.
    """
    if mode not in ('compact', 'flat'):
        raise ValueError('mode must be "compact" or "flat".')
    peer_mods = set(peer.get('allowed_modules') or ALL_MODULES) & set(ALL_MODULES)
    default_workspace = 'default'
    active = set(peer_mods)

    if requested_workspace:
        from gpu_mcp.workspace import clean_workspace_id
        default_workspace = clean_workspace_id(requested_workspace)

    if requested_modules:
        unknown = [m for m in requested_modules if m not in ALL_MODULES]
        if unknown:
            raise ValueError('Unknown modules: ' + ', '.join(unknown))
        denied = [m for m in requested_modules if m not in peer_mods]
        if denied:
            raise ValueError('Peer is not permitted to use modules: ' + ', '.join(denied))
        active &= set(requested_modules)

    ordered = tuple(m for m in ALL_MODULES if m in active)
    return ordered, default_workspace, mode


def _build_compact_tools(active_modules, default_workspace='default'):
    """5 minimal, cache-stable tools covering ALL active engines via lazy `gpu_help` discovery."""
    mods = set(active_modules)
    eng_list = list(active_modules)
    ws_hint = f'Ephemeral server workspace id (auto-created on demand; defaults to "{default_workspace}").'

    tools = [
        _t(
            'gpu_help',
            'Check live GPU engine readiness/capacity, or pass engine to load exact actions & argument schemas on demand (saves tokens).',
            {'engine': {'type': 'string', 'enum': eng_list} if eng_list else STR},
            readonly=True,
        ),
        _t(
            'gpu_run',
            f'Execute an action on any enabled GPU engine ({", ".join(eng_list) or "none"}). Workspaces are auto-created on demand (no host project setup needed). Call gpu_help(engine) for exact fields.',
            {
                'engine': {'type': 'string', 'enum': eng_list} if eng_list else STR,
                'action': {'type': 'string', 'description': 'Engine action (e.g. run, workflows, start, state, stop, tools, call, capture, run_script).'},
                'workspace_id': {'type': 'string', 'description': ws_hint},
                'arguments': {'type': 'object', 'description': 'Action arguments object; inspect exact fields with gpu_help(engine).'},
                'request_id': {'type': 'string', 'description': 'Optional 32-hex idempotency key for async jobs.'},
            },
            ['engine', 'action'],
            readonly=False,
        ),
        _t(
            'gpu_artifact',
            'Inspect artifact metadata (bytes, sha256, mime_type) and optionally return a metadata-stripped PNG inline preview.',
            {'artifact_id': STR, 'inline_preview': BOOL},
            ['artifact_id'],
            readonly=True,
        ),
    ]

    if mods & ASYNC_MODULES:
        tools.append(_t(
            'gpu_job',
            'Track or control async GPU jobs (ComfyUI/Godot/Blender/Sandbox): status, wait (up to 60s, instant wakeup), or cancel.',
            {
                'action': {'type': 'string', 'enum': ['status', 'wait', 'cancel']},
                'job_id': STR,
                'max_wait_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 60},
            },
            ['action', 'job_id'],
            readonly=False,
        ))

    if mods & WORKSPACE_MODULES:
        tools.append(_t(
            'gpu_workspace',
            'Manage workspaces & approved dirs: list, files, read, write, extract, git (all safe git ops, gh blocked), git_pull, deps (pip/uv/npm/pnpm/yarn/mvn/gradle fetch/cargo/go/composer into workspace), or delete.',
            {
                'action': {'type': 'string', 'enum': ['list', 'files', 'read', 'write', 'extract', 'git', 'git_pull', 'deps', 'delete']},
                'workspace_id': {'type': 'string', 'description': ws_hint},
                'arguments': {'type': 'object', 'description': 'Action-specific params (e.g. path, prefix, files, archive_path, destination, cmd/args for git/deps, python_version, subdir, remote/branch).'},
            },
            ['action'],
            readonly=False,
        ))

    tools.sort(key=lambda item: item['name'])
    return tools


def _ws_prop(default_workspace):
    return {'workspace_id': {'type': 'string', 'description': f'Ephemeral workspace id (auto-created; default "{default_workspace}").'}}, []


def _build_flat_tools(active_modules, default_workspace='default'):
    """Optional flat mode exposing per-engine tools directly (useful with `?mode=flat&modules=...`)."""
    mods = set(active_modules)
    tools = []
    pp, pr = _ws_prop(default_workspace)

    tools.append(_t('gpu_status', 'Check enabled GPU engine availability, isolation status, and abstract queue capacity.', readonly=True))
    tools.append(_t('artifact_info', 'Inspect artifact metadata and optionally return a stripped PNG inline preview.', {'artifact_id': STR, 'inline_preview': BOOL}, ['artifact_id'], readonly=True))

    if mods & ASYNC_MODULES:
        tools.append(_t('job_status', 'Inspect status, progress, result, and artifacts of an async job.', {'job_id': STR}, ['job_id'], readonly=True))
        tools.append(_t('job_wait', 'Wait up to 60s for an async job to finish (instant wakeup).', {'job_id': STR, 'max_wait_seconds': {'type': 'integer', 'minimum': 1, 'maximum': 60}}, ['job_id'], readonly=True))
        tools.append(_t('job_cancel', 'Cancel a queued or running async job.', {'job_id': STR}, ['job_id'], readonly=False))

    if mods & WORKSPACE_MODULES:
        tools.append(_t('workspace_list', 'List active ephemeral workspaces for this peer.', readonly=True))
        tools.append(_t('workspace_files', 'List files inside a workspace.', {**pp, 'prefix': STR, 'offset': INT, 'limit': INT}, pr, readonly=True))
        tools.append(_t('workspace_read', 'Read a UTF-8 text file (<= 256 KB) with host metadata redacted.', {**pp, 'path': STR}, [*pr, 'path'], readonly=True))
        tools.append(_t('workspace_write', 'Atomically write 1..20 small UTF-8 text files (<= 256 KB each).', {**pp, 'files': {'type': 'array', 'items': {'type': 'object', 'properties': {'path': STR, 'content': STR}, 'required': ['path', 'content'], 'additionalProperties': False}}}, [*pr, 'files'], readonly=False))
        tools.append(_t('workspace_extract', 'Extract a synced zip/tar archive into a new folder inside the workspace.', {**pp, 'archive_path': STR, 'destination': STR, 'strip_components': INT, 'expected_sha256': STR}, [*pr, 'archive_path', 'destination'], readonly=False))
        tools.append(_t('workspace_git', 'Run a safe git operation on a server-approved Git directory (gh strictly blocked, repo hooks disabled).', {**pp, 'cmd': STR, 'args': STR_LIST, 'timeout_seconds': INT}, pr, readonly=False))
        tools.append(_t('workspace_git_pull', 'Fast-forward git pull a server-approved Git directory (repo hooks disabled).', {**pp, 'remote': STR, 'branch': STR}, pr, readonly=False))
        tools.append(_t('workspace_deps', 'Install/download dependencies inside a workspace (pip/uv/npm/pnpm/yarn/mvn/gradle fetch/cargo/go/composer; zero host RCE).', {**pp, 'cmd': STR, 'args': STR_LIST, 'subdir': STR, 'python_version': STR, 'timeout_seconds': INT}, pr, readonly=False))
        tools.append(_t('workspace_delete', 'Delete an ephemeral server workspace to free disk space.', {**pp}, pr, readonly=False, destructive=True))

    if 'comfyui' in mods:
        tools.append(_t('comfy_workflows', 'Search ComfyUI workflows (query) or fetch full schema for one workflow (name).', {'query': STR, 'name': STR, 'full': BOOL}, readonly=True))
        tools.append(_t('comfy_run', 'Queue a ComfyUI workflow asynchronously; returns job_id.', {'workflow_id': STR, 'parameters': OBJ, 'request_id': STR}, ['workflow_id'], readonly=False))
        tools.append(_t('comfy_upload', 'Upload a small base64 asset (<= 12 MB) to ComfyUI.', {'filename': STR, 'content_base64': STR}, ['filename', 'content_base64'], readonly=False))

    if 'unreal' in mods:
        tools.append(_t('unreal_session', 'Manage Unreal Engine 5.8 Editor lifecycle (start/state/stop).', {**pp, 'action': {'type': 'string', 'enum': ['start', 'state', 'stop']}, 'project_subdir': STR, 'uproject': STR, 'render_offscreen': BOOL}, [*pr, 'action'], readonly=False))
        tools.append(_t('unreal_tools', 'Discover official Unreal Engine 5.8 MCP tools (query/name/full/refresh).', {**pp, 'query': STR, 'name': STR, 'full': BOOL, 'refresh': BOOL}, pr, readonly=True))
        tools.append(_t('unreal_call', 'Invoke an official Unreal Engine 5.8 MCP tool.', {**pp, 'name': STR, 'arguments': OBJ}, [*pr, 'name'], readonly=False))

    if 'godot' in mods:
        tools.append(_t('godot_capture', 'Render a Godot .tscn scene on GPU and save a stripped PNG artifact.', {**pp, 'scene': STR, 'width': INT, 'height': INT, 'wait_seconds': NUM, 'renderer': {'type': 'string', 'enum': ['forward_plus', 'mobile', 'gl_compatibility']}, 'project_subdir': STR, 'user_args': STR_LIST, 'request_id': STR}, pr, readonly=False))
        tools.append(_t('godot_run_script', 'Run a project .gd script (requires allow_scripts) and collect artifacts.', {**pp, 'script': STR, 'project_subdir': STR, 'headless': BOOL, 'user_args': STR_LIST, 'output_paths': STR_LIST, 'timeout_seconds': INT, 'request_id': STR}, [*pr, 'script'], readonly=False))

    if 'blender' in mods:
        tools.append(_t('blender_run', 'Run a typed Blender operation asynchronously (returns job_id).', {**pp, 'operation': {'type': 'string', 'enum': ['scene_info', 'open', 'save', 'import_asset', 'export_asset', 'create_primitive', 'set_transform', 'set_material', 'set_camera', 'delete_object', 'render', 'viewport_capture', 'execute_code', 'run_script', 'batch']}, 'arguments': OBJ, 'request_id': STR}, [*pr, 'operation'], readonly=False))
        tools.append(_t('blender_session', 'List recent Blender tasks, cancel a task, or stop managed Blender.', {**pp, 'action': {'type': 'string', 'enum': ['tasks', 'cancel', 'stop']}, 'job_id': STR}, ['action'], readonly=False))

    if 'unity' in mods:
        tools.append(_t('unity_session', 'Manage Unity Editor lifecycle (start/state/recover/stop).', {**pp, 'action': {'type': 'string', 'enum': ['start', 'state', 'recover', 'stop']}, 'project_subdir': STR, 'discard_changes': BOOL}, [*pr, 'action'], readonly=False))
        tools.append(_t('unity_tools', 'Discover Unity MCP & CLI tools (query/name/full/refresh).', {**pp, 'query': STR, 'name': STR, 'full': BOOL, 'refresh': BOOL}, pr, readonly=True))
        tools.append(_t('unity_call', 'Invoke a Unity tool discovered via unity_tools.', {**pp, 'name': STR, 'arguments': OBJ}, [*pr, 'name'], readonly=False))

    if 'vroid' in mods:
        tools.append(_t('vroid_tools', 'List supported VRoid Studio operations and workflow.', readonly=True))
        tools.append(_t('vroid_call', 'Control managed VRoid Studio.', {**pp, 'operation': STR, 'arguments': OBJ}, [*pr, 'operation'], readonly=False))
        tools.append(_t('vroid_stop', 'Stop managed VRoid Studio (requires discard_changes=true).', {**pp, 'discard_changes': BOOL}, [*pr, 'discard_changes'], readonly=False))

    if 'sandbox' in mods:
        tools.append(_t('sandbox_info', 'Check OS kernel sandbox readiness and available script runtimes.', readonly=True))
        tools.append(_t('sandbox_run', 'Run a command (e.g. cmd="pytest -q") or Python/Shell script inside OS kernel filesystem+network isolation.', {
            **pp,
            'cmd': STR,
            'runtime': {'type': 'string', 'enum': ['python', 'shell']},
            'code': STR,
            'script': STR,
            'module': STR,
            'args': STR_LIST,
            'subdir': STR,
            'output_paths': STR_LIST,
            'env': OBJ,
            'timeout_seconds': INT,
            'request_id': STR,
        }, pr, readonly=False))

    tools.sort(key=lambda item: item['name'])
    return tools


def build_tools(active_modules, default_workspace='default', *, mode='compact'):
    if mode == 'flat':
        return _build_flat_tools(active_modules, default_workspace)
    return _build_compact_tools(active_modules, default_workspace)


def _ok_mcp(payload):
    if isinstance(payload, dict) and 'content' in payload and isinstance(payload['content'], list):
        return {'content': payload['content'], 'isError': bool(payload.get('isError', False))}
    clean = redact_json(payload)
    text = json.dumps(clean, ensure_ascii=False, separators=(',', ':'))
    return {'content': [{'type': 'text', 'text': text}], 'isError': False}


def _err_mcp(exc):
    msg = redact_text(str(exc))[:1500] or 'Tool execution failed.'
    return {'content': [{'type': 'text', 'text': msg}], 'isError': True}


def _dispatch_engine_action(runtime, peer, engine, action, project_id, args, request_id):
    peer_id = peer['id']
    if engine == 'comfyui':
        if action == 'workflows':
            return runtime.comfy.list_workflows(query=args.get('query'), name=args.get('name'), full=bool(args.get('full', False)))
        if action == 'run':
            _require_keys(args, ('workflow_id',), 'comfyui.run')
            return runtime.comfy.submit_workflow(
                args['workflow_id'], args.get('parameters') or {},
                project_id=project_id, request_id=request_id or args.get('request_id'),
                peer_id=peer_id,
            )
        if action == 'upload':
            _require_keys(args, ('filename', 'content_base64'), 'comfyui.upload')
            if len(args.get('content_base64', '')) > 17 * 1024 * 1024:
                raise ValueError('Inline upload exceeds 12 MB; use gpu_transfer(action="upload_comfy").')
            return runtime.comfy.upload_base64(args['filename'], args['content_base64'])
        raise ValueError(f'Unknown comfyui action "{action}". Valid: workflows, run, upload.')

    if engine == 'unreal':
        if action in ('start', 'state', 'stop'):
            return runtime.unreal.session_action(
                project_id, action,
                project_subdir=args.get('project_subdir'),
                uproject=args.get('uproject'),
                render_offscreen=bool(args.get('render_offscreen', False)),
                peer=peer,
            )
        if action == 'tools':
            return runtime.unreal.list_tools(
                project_id, query=args.get('query'), name=args.get('name'),
                full=bool(args.get('full', False)), refresh=bool(args.get('refresh', False)), peer=peer,
            )
        if action == 'call':
            _require_keys(args, ('name',), 'unreal.call')
            return runtime.unreal.call_tool(project_id, args['name'], args.get('arguments') or {}, peer=peer)
        raise ValueError(f'Unknown unreal action "{action}". Valid: start, state, stop, tools, call.')

    if engine == 'godot':
        if action == 'capture':
            return runtime.godot.queue_capture(
                project_id,
                scene=args.get('scene', 'scenes/main.tscn'),
                width=args.get('width', 1280), height=args.get('height', 720),
                wait_seconds=args.get('wait_seconds', 3.0),
                renderer=args.get('renderer', 'forward_plus'),
                project_subdir=args.get('project_subdir'),
                user_args=args.get('user_args'),
                request_id=request_id or args.get('request_id'),
                peer=peer,
            )
        if action == 'run_script':
            _require_keys(args, ('script',), 'godot.run_script')
            return runtime.godot.queue_script(
                project_id, args['script'],
                project_subdir=args.get('project_subdir'),
                headless=bool(args.get('headless', False)),
                user_args=args.get('user_args'),
                output_paths=args.get('output_paths'),
                timeout_seconds=args.get('timeout_seconds', 600),
                request_id=request_id or args.get('request_id'),
                peer=peer,
            )
        raise ValueError(f'Unknown godot action "{action}". Valid: capture, run_script.')

    if engine == 'blender':
        if action == 'run':
            _require_keys(args, ('operation',), 'blender.run')
            return runtime.blender.queue_operation(
                project_id, args['operation'], args.get('arguments') or {},
                request_id=request_id or args.get('request_id'), peer=peer,
            )
        if action in ('tasks', 'cancel', 'stop'):
            return runtime.blender.session_action(action, project_id=project_id, job_id=args.get('job_id'), peer=peer)
        raise ValueError(f'Unknown blender action "{action}". Valid: run, tasks, cancel, stop.')

    if engine == 'unity':
        if action in ('start', 'state', 'recover', 'stop'):
            return runtime.unity.session_action(
                project_id, action,
                project_subdir=args.get('project_subdir'),
                discard_changes=bool(args.get('discard_changes', False)),
                peer=peer,
            )
        if action == 'tools':
            return runtime.unity.list_tools(
                project_id, query=args.get('query'), name=args.get('name'),
                full=bool(args.get('full', False)), refresh=bool(args.get('refresh', False)), peer=peer,
            )
        if action == 'call':
            _require_keys(args, ('name',), 'unity.call')
            return runtime.unity.call_tool(project_id, args['name'], args.get('arguments') or {}, peer=peer)
        raise ValueError(f'Unknown unity action "{action}". Valid: start, state, recover, stop, tools, call.')

    if engine == 'vroid':
        if action == 'tools':
            return runtime.vroid.tools_catalog()
        if action == 'call':
            _require_keys(args, ('operation',), 'vroid.call')
            return runtime.vroid.call(project_id, args['operation'], args.get('arguments') or {}, peer=peer)
        if action == 'stop':
            return runtime.vroid.stop(project_id, discard_changes=bool(args.get('discard_changes', False)), peer=peer)
        raise ValueError(f'Unknown vroid action "{action}". Valid: tools, call, stop.')

    if engine == 'sandbox':
        if action == 'info':
            return runtime.sandbox.info()
        if action == 'run':
            return runtime.sandbox.queue_run(
                project_id,
                runtime=args.get('runtime', 'python'),
                cmd=args.get('cmd'),
                code=args.get('code'),
                script=args.get('script'),
                module=args.get('module'),
                args=args.get('args'),
                subdir=args.get('subdir'),
                output_paths=args.get('output_paths'),
                env=args.get('env'),
                timeout_seconds=args.get('timeout_seconds', 300),
                request_id=request_id or args.get('request_id'),
                peer=peer,
            )
        raise ValueError(f'Unknown sandbox action "{action}". Valid: info, run.')

    raise ValueError(f'Unknown engine: {engine}')


def _artifact_reply(runtime, peer, args):
    rec, path = runtime.artifacts.get(args['artifact_id'], peer_id=peer['id'])
    meta = runtime.artifacts.public(rec)
    if args.get('inline_preview') and meta['mime_type'] == 'image/png' and meta['bytes'] <= 6 * 1024 * 1024:
        b64 = strip_png_base64(base64.b64encode(path.read_bytes()).decode('ascii'))
        return {
            'content': [
                {'type': 'text', 'text': json.dumps(meta, ensure_ascii=False, separators=(',', ':'))},
                {'type': 'image', 'mimeType': 'image/png', 'data': b64},
            ],
            'isError': False,
        }
    return _ok_mcp(meta)


def dispatch_tool(runtime, peer, active_modules, default_workspace, name, arguments, *, mode='compact'):
    """Validate tool scope and dispatch either compact or flat MCP tools."""
    tools = build_tools(active_modules, default_workspace, mode=mode)
    by_name = {t['name']: t for t in tools}
    if name not in by_name:
        return _err_mcp(f'Tool "{name}" is not available in this session (mode={mode}, modules={", ".join(active_modules)}).')
    args = arguments or {}
    if not isinstance(args, dict):
        return _err_mcp('arguments must be a JSON object.')

    peer_id = peer['id']

    def resolve_ws(allow_none=False):
        val = args.get('workspace_id') or args.get('project_id')
        if val:
            return val
        return None if allow_none else (default_workspace or 'default')

    try:
        _validate_tool_args(by_name[name]['inputSchema'], args)

        # --- COMPACT MODE TOOLS ---
        if name == 'gpu_help':
            eng = args.get('engine')
            if eng:
                if eng not in active_modules:
                    raise ValueError(f'Engine "{eng}" is not enabled for this session.')
                return _ok_mcp({
                    'engine': eng,
                    'status': runtime.engines_status(active_modules=(eng,)).get(eng),
                    **ENGINE_DOCS[eng],
                })
            return _ok_mcp({
                'status': 'ok',
                'mode': mode,
                'default_workspace': default_workspace,
                'capacity': runtime.scheduler.remote_status(),
                'engines': {
                    m: {'summary': ENGINE_DOCS[m]['summary'], 'actions': sorted(ENGINE_DOCS[m]['actions'].keys()), **st}
                    for m, st in runtime.engines_status(active_modules=active_modules).items()
                },
                'workspace_actions': WORKSPACE_DOC,
                'tip': 'Workspaces are auto-created on demand (no host project needed). Call gpu_help(engine) for exact fields.',
            })

        if name == 'gpu_run':
            eng = args.get('engine')
            act = args.get('action')
            if eng not in active_modules:
                raise ValueError(f'Engine "{eng}" is not enabled in this session (enabled: {", ".join(active_modules)}).')
            allow_none = (eng == 'comfyui') or (eng == 'sandbox' and act == 'info') or (eng == 'blender' and act in ('tasks', 'cancel'))
            wid = resolve_ws(allow_none=allow_none)
            sub_args = args.get('arguments') or {}
            if not isinstance(sub_args, dict):
                raise ValueError('arguments must be a JSON object.')
            return _ok_mcp(_dispatch_engine_action(runtime, peer, eng, act, wid, sub_args, args.get('request_id')))

        if name == 'gpu_job':
            act = args.get('action')
            jid = args['job_id']
            if act == 'status':
                return _ok_mcp(runtime.jobs.get(jid, peer_id=peer_id))
            if act == 'wait':
                return _ok_mcp(runtime.jobs.wait(jid, args.get('max_wait_seconds', 30), peer_id=peer_id))
            if act == 'cancel':
                return _ok_mcp(runtime.jobs.cancel(jid, peer_id=peer_id))
            raise ValueError('action must be status, wait, or cancel.')

        if name == 'gpu_workspace':
            act = args.get('action')
            sub = args.get('arguments') or {}
            if not isinstance(sub, dict):
                raise ValueError('arguments must be a JSON object.')
            if act == 'list':
                return _ok_mcp({'workspaces': runtime.workspaces.list_workspaces(peer=peer)})
            wid = resolve_ws()
            if act == 'files':
                return _ok_mcp(runtime.workspaces.list_files(wid, sub.get('prefix', ''), sub.get('offset', 0), sub.get('limit', 200), peer=peer))
            if act == 'read':
                _require_keys(sub, ('path',), 'gpu_workspace.read')
                return _ok_mcp(runtime.workspaces.read_text_file(wid, sub['path'], peer=peer))
            if act == 'write':
                _require_keys(sub, ('files',), 'gpu_workspace.write')
                return _ok_mcp(runtime.workspaces.write_text_files(wid, sub['files'], peer=peer))
            if act == 'extract':
                _require_keys(sub, ('archive_path', 'destination'), 'gpu_workspace.extract')
                return _ok_mcp(runtime.workspaces.extract_archive(
                    wid, sub['archive_path'], sub['destination'],
                    sub.get('strip_components', 0), sub.get('expected_sha256'), peer=peer,
                ))
            if act == 'git':
                return _ok_mcp(runtime.workspaces.git_run(
                    wid,
                    args=sub.get('args'),
                    cmd=sub.get('cmd'),
                    timeout_seconds=sub.get('timeout_seconds', 120),
                    peer=peer,
                ))
            if act == 'git_pull':
                return _ok_mcp(runtime.workspaces.git_pull(
                    wid, remote=sub.get('remote', 'origin'), branch=sub.get('branch'), peer=peer,
                ))
            if act == 'deps':
                return _ok_mcp(runtime.workspaces.deps_install(
                    wid,
                    args=sub.get('args'),
                    cmd=sub.get('cmd'),
                    subdir=sub.get('subdir'),
                    python_version=sub.get('python_version'),
                    timeout_seconds=sub.get('timeout_seconds', 300),
                    peer=peer,
                ))
            if act == 'delete':
                return _ok_mcp(runtime.workspaces.delete_workspace(wid, peer=peer))
            raise ValueError('action must be list, files, read, write, extract, git, git_pull, deps, or delete.')

        if name in ('gpu_artifact', 'artifact_info'):
            return _artifact_reply(runtime, peer, args)

        # --- FLAT MODE TOOLS ---
        if name == 'gpu_status':
            return _ok_mcp({
                'status': 'ok',
                'active_modules': list(active_modules),
                'default_workspace': default_workspace,
                'capacity': runtime.scheduler.remote_status(),
                'engines': runtime.engines_status(active_modules=active_modules),
            })
        if name == 'job_status':
            return _ok_mcp(runtime.jobs.get(args['job_id'], peer_id=peer_id))
        if name == 'job_wait':
            return _ok_mcp(runtime.jobs.wait(args['job_id'], args.get('max_wait_seconds', 30), peer_id=peer_id))
        if name == 'job_cancel':
            return _ok_mcp(runtime.jobs.cancel(args['job_id'], peer_id=peer_id))
        if name == 'workspace_list':
            return _ok_mcp({'workspaces': runtime.workspaces.list_workspaces(peer=peer)})
        if name == 'workspace_files':
            return _ok_mcp(runtime.workspaces.list_files(resolve_ws(), args.get('prefix', ''), args.get('offset', 0), args.get('limit', 200), peer=peer))
        if name == 'workspace_read':
            return _ok_mcp(runtime.workspaces.read_text_file(resolve_ws(), args['path'], peer=peer))
        if name == 'workspace_write':
            return _ok_mcp(runtime.workspaces.write_text_files(resolve_ws(), args['files'], peer=peer))
        if name == 'workspace_extract':
            return _ok_mcp(runtime.workspaces.extract_archive(resolve_ws(), args['archive_path'], args['destination'], args.get('strip_components', 0), args.get('expected_sha256'), peer=peer))
        if name == 'workspace_git':
            return _ok_mcp(runtime.workspaces.git_run(resolve_ws(), args=args.get('args'), cmd=args.get('cmd'), timeout_seconds=args.get('timeout_seconds', 120), peer=peer))
        if name == 'workspace_git_pull':
            return _ok_mcp(runtime.workspaces.git_pull(resolve_ws(), remote=args.get('remote', 'origin'), branch=args.get('branch'), peer=peer))
        if name == 'workspace_deps':
            return _ok_mcp(runtime.workspaces.deps_install(
                resolve_ws(), args=args.get('args'), cmd=args.get('cmd'), subdir=args.get('subdir'),
                python_version=args.get('python_version'), timeout_seconds=args.get('timeout_seconds', 300), peer=peer,
            ))
        if name == 'workspace_delete':
            return _ok_mcp(runtime.workspaces.delete_workspace(resolve_ws(), peer=peer))

        flat_map = {
            'comfy_workflows': ('comfyui', 'workflows', True),
            'comfy_run': ('comfyui', 'run', True),
            'comfy_upload': ('comfyui', 'upload', True),
            'unreal_session': ('unreal', args.get('action'), False),
            'unreal_tools': ('unreal', 'tools', False),
            'unreal_call': ('unreal', 'call', False),
            'godot_capture': ('godot', 'capture', False),
            'godot_run_script': ('godot', 'run_script', False),
            'blender_run': ('blender', 'run', False),
            'blender_session': ('blender', args.get('action'), args.get('action') in ('tasks', 'cancel')),
            'unity_session': ('unity', args.get('action'), False),
            'unity_tools': ('unity', 'tools', False),
            'unity_call': ('unity', 'call', False),
            'vroid_tools': ('vroid', 'tools', True),
            'vroid_call': ('vroid', 'call', False),
            'vroid_stop': ('vroid', 'stop', False),
            'sandbox_info': ('sandbox', 'info', True),
            'sandbox_run': ('sandbox', 'run', False),
        }
        if name in flat_map:
            eng, act, allow_none = flat_map[name]
            wid = resolve_ws(allow_none=allow_none)
            return _ok_mcp(_dispatch_engine_action(runtime, peer, eng, act, wid, args, args.get('request_id')))

        return _err_mcp(f'Unhandled tool: {name}')
    except Exception as exc:
        return _err_mcp(exc)
