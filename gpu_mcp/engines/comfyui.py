"""ComfyUI adapter, editor-to-API workflow converter, and async job integration."""
import base64
import copy
import hashlib
import json
import logging
import math
import os
import pathlib
import re
import secrets
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from gpu_mcp.config import atomic_write_json
from gpu_mcp.privacy import redact_text
from gpu_mcp.process import SENSITIVE_ENV_TOKENS

SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
TEXT_FIELDS = frozenset({
    'text', 'prompt', 'positive', 'negative', 'negative_prompt',
    'caption', 'lyrics', 'description', 'instruction', 'instructions',
})
ASSET_FIELDS = frozenset({'image', 'audio', 'video', 'input_image', 'image_path', 'audio_path', 'video_path'})
PRIVATE_FIELDS_RE = re.compile(
    r'device|gpu|vram|memory|offload|cache|filename|folder|directory|output|path|model|checkpoint|ckpt|unet|clip_name|vae_name',
    re.I,
)
UPLOAD_EXTS = frozenset({
    '.png', '.jpg', '.jpeg', '.webp', '.bmp', '.tif', '.tiff',
    '.mp4', '.mov', '.webm', '.wav', '.mp3', '.flac', '.glb', '.gltf', '.obj', '.ply',
})


class ConversionError(ValueError):
    pass


def _safe_rel(value):
    return (
        isinstance(value, str)
        and '\\' not in value
        and ':' not in value
        and not value.startswith('/')
        and all(part not in ('..', '.') for part in value.split('/'))
    )


def validate_workflow(value):
    if not isinstance(value, dict) or not SLUG_RE.fullmatch(value.get('id', '')):
        raise ValueError('Workflow needs a lowercase id, name, prompt, and parameters.')
    prompt = value.get('prompt')
    if not isinstance(prompt, dict) or not prompt or len(prompt) > 2000 or 'nodes' in prompt:
        raise ValueError('Use the ComfyUI API-format prompt graph.')
    for node in prompt.values():
        if not isinstance(node, dict) or not isinstance(node.get('class_type'), str) or not isinstance(node.get('inputs'), dict):
            raise ValueError('Invalid API-format node.')
    for name, spec in value.get('parameters', {}).items():
        if not SLUG_RE.fullmatch(name) or spec.get('type') not in ('string', 'integer', 'number', 'boolean'):
            raise ValueError(f'Invalid workflow parameter: {name}')
        target = prompt.get(str(spec.get('node')), {}).get('inputs', {})
        if spec.get('input') not in target or isinstance(target[spec['input']], (list, dict)):
            raise ValueError(f'Parameter {name} must reference a literal node input.')
        if 'enum' in spec and (not isinstance(spec['enum'], list) or not spec['enum']):
            raise ValueError(f'Parameter {name} enum must be non-empty.')
    return value


def apply_parameters(workflow, values):
    if not isinstance(values, dict):
        raise ValueError('parameters must be a JSON object.')
    prompt = copy.deepcopy(workflow['prompt'])
    for node_id, field in workflow.get('random_seeds', []):
        if node_id in prompt and field in prompt[node_id].get('inputs', {}):
            prompt[node_id]['inputs'][field] = secrets.randbelow(2**53)
    specs = workflow.get('parameters', {})
    for name, value in values.items():
        if name not in specs:
            raise ValueError(f'Parameter is not exposed: {name}')
        spec = specs[name]
        ok = {
            'string': isinstance(value, str),
            'integer': type(value) is int,
            'number': type(value) in (int, float),
            'boolean': type(value) is bool,
        }[spec['type']]
        if not ok:
            raise ValueError(f'Wrong type for parameter {name} (expected {spec["type"]}).')
        if isinstance(value, str) and len(value) > spec.get('maxLength', 32000):
            raise ValueError(f'Parameter {name} exceeds max length.')
        if type(value) in (int, float):
            if not math.isfinite(value) or value < spec.get('minimum', -1e16) or value > spec.get('maximum', 1e16):
                raise ValueError(f'Parameter {name} is out of range.')
        if 'enum' in spec and value not in spec['enum']:
            raise ValueError(f'Invalid option for {name}.')
        if spec.get('asset') and (not _safe_rel(value) or not value or re.match(r'^[a-zA-Z]+:', value)):
            raise ValueError(f'Asset parameter {name} must be a relative ComfyUI input reference.')
        prompt[str(spec['node'])]['inputs'][spec['input']] = value
    return prompt


# --- Editor JSON -> API prompt conversion ---

def _links_for(graph):
    out = {}
    for link in graph.get('links', []):
        if isinstance(link, list):
            ident, origin, slot, target, target_slot = link[:5]
        else:
            ident, origin, slot, target, target_slot = (
                link[k] for k in ('id', 'origin_id', 'origin_slot', 'target_id', 'target_slot')
            )
        out[str(ident)] = (str(origin), slot, str(target), target_slot)
    return out


def _input_schema(schema):
    val = schema.get('input', {})
    return {**val.get('required', {}), **val.get('optional', {})}


def _widget_kind(spec):
    kind = spec[0]
    opts = spec[1] if len(spec) > 1 and isinstance(spec[1], dict) else {}
    return (isinstance(kind, list) or kind in ('STRING', 'INT', 'FLOAT', 'BOOLEAN', 'COMBO', 'COMFY_DYNAMICCOMBO_V3')) and not opts.get('forceInput')


def _seed_control(kind, name, opts):
    return opts.get('control_after_generate') or (
        name == 'seed' and kind in ('Hy3D21MeshGenerator', 'Hy3DMultiViewsGenerator')
    )


def _widget_values(node, schema):
    named = node.get('widgets_values_named')
    if isinstance(named, dict):
        return copy.deepcopy(named)
    values = node.get('widgets_values') or []
    if isinstance(values, dict):
        return copy.deepcopy(values)
    fields = _input_schema(schema)
    order = schema.get('input_order', {})
    names = [n for grp in ('required', 'optional') for n in order.get(grp, schema.get('input', {}).get(grp, {}))]
    result = {}
    idx = 0
    for name in names:
        spec = fields[name]
        if not _widget_kind(spec):
            continue
        if idx >= len(values):
            slot = next((s for s in node.get('inputs', []) if s.get('name') == name), {})
            if slot.get('link') is not None:
                continue
            raise ConversionError('A saved widget value is missing; re-save workflow in ComfyUI.')
        result[name] = copy.deepcopy(values[idx])
        idx += 1
        opts = spec[1] if len(spec) > 1 and isinstance(spec[1], dict) else {}
        if _seed_control(node['type'], name, opts) and idx < len(values) and values[idx] in ('fixed', 'randomize', 'increment', 'decrement'):
            result['control_after_generate'] = values[idx]
            idx += 1
        if spec[0] == 'COMFY_DYNAMICCOMBO_V3':
            sel = next((v for v in opts.get('options', []) if v.get('key') == result[name]), None)
            if not sel:
                raise ConversionError('Dynamic widget option is unavailable.')
            for child in _input_schema({'input': sel.get('inputs', {})}):
                if idx >= len(values):
                    raise ConversionError('Dynamic widget value is missing.')
                result[name + '.' + child] = values[idx]
                idx += 1
    img_up = any(len(s) > 1 and isinstance(s[1], dict) and s[1].get('image_upload') is True for s in fields.values())
    if idx < len(values) and (img_up or node['type'] in ('LoadImage', 'LoadImageMask')) and values[idx:] == ['image']:
        idx = len(values)
    if idx != len(values):
        raise ConversionError('Custom widget layout requires API-format export.')
    return result


def editor_to_prompt(workflow, schemas):
    definitions = {g['id']: g for g in workflow.get('definitions', {}).get('subgraphs', [])}
    output = {}
    random_seeds = set()
    unconnected = object()

    def clone(val):
        return unconnected if val is unconnected else copy.deepcopy(val)

    def boundary_values(node, defn):
        for key in ('widgets_values_named', 'widgets_values'):
            if isinstance(node.get(key), dict):
                return copy.deepcopy(node[key])
        vals = node.get('widgets_values') or []
        names = [f['name'] for f in defn.get('inputs', []) if f.get('type') in ('STRING', 'INT', 'FLOAT', 'BOOLEAN', 'COMBO')]
        if len(vals) != len(names):
            raise ConversionError('Subgraph widget layout requires API-format export.')
        return dict(zip(names, copy.deepcopy(vals)))

    def expand(graph, prefix='', boundary=None, stack=()):
        nodes = {str(n['id']): n for n in graph.get('nodes', [])}
        links = _links_for(graph)
        nested = {}
        resolving = set()
        built = set()
        input_id = str(graph.get('inputNode', {}).get('id', -10))

        def read_input(node, slot):
            if not (0 <= slot < len(node.get('inputs', []))):
                raise ConversionError('Workflow input slot missing.')
            field = node['inputs'][slot]
            if field.get('link') is not None:
                link = links.get(str(field['link']))
                if not link:
                    raise ConversionError('Workflow link missing.')
                return resolve(link[0], link[1])
            vals = _widget_values(node, schemas.get(node['type'], {}))
            name = field.get('widget', {}).get('name', field['name'])
            if name not in vals:
                raise ConversionError('Subgraph input value missing.')
            return copy.deepcopy(vals[name])

        def read_boundary(node, defn, slot):
            fields = defn.get('inputs')
            if fields is None:
                return read_input(node, slot)
            if not (0 <= slot < len(fields)):
                raise ConversionError('Subgraph boundary input missing.')
            name = fields[slot]['name']
            matches = [i for i, f in enumerate(node.get('inputs', [])) if f.get('name') == name]
            if len(matches) > 1:
                raise ConversionError('Ambiguous subgraph boundary input.')
            if matches and node['inputs'][matches[0]].get('link') is not None:
                return read_input(node, matches[0])
            vals = boundary_values(node, defn)
            return copy.deepcopy(vals[name]) if name in vals else unconnected

        def resolve(node_id, slot):
            key = (node_id, slot)
            if key in resolving:
                raise ConversionError('Workflow link cycle detected.')
            resolving.add(key)
            try:
                if node_id == input_id and boundary is not None:
                    return clone(boundary(slot))
                node = nodes.get(node_id)
                if not node:
                    raise ConversionError('Linked node missing.')
                kind = node['type']
                mode = node.get('mode', 0)
                if mode == 2:
                    raise ConversionError('Active output depends on a muted node.')
                if kind in ('Reroute', 'Reroute (rgthree)'):
                    return read_input(node, 0)
                if kind == 'PrimitiveNode':
                    vals = node.get('widgets_values') or []
                    if not vals:
                        raise ConversionError('Primitive widget has no value.')
                    return copy.deepcopy(vals[0])
                if mode == 4:
                    out_type = node.get('outputs', [])[slot].get('type')
                    slots = [i for i, s in enumerate(node.get('inputs', [])) if s.get('link') is not None and s.get('type') in (out_type, '*')]
                    chosen = slot if slot in slots else (slots[0] if len(slots) == 1 else None)
                    if chosen is None:
                        raise ConversionError('Ambiguous bypass connection.')
                    return read_input(node, chosen)
                if kind in definitions:
                    if node_id not in nested:
                        if kind in stack or len(stack) > 12:
                            raise ConversionError('Recursive subgraphs unsupported.')
                        nested[node_id] = expand(definitions[kind], prefix + node_id + ':', lambda i: read_boundary(node, definitions[kind], i), stack + (kind,))
                    return nested[node_id](slot)
                build(node_id)
                return [prefix + node_id, slot]
            finally:
                resolving.remove(key)

        def build(node_id):
            if node_id in built:
                return
            built.add(node_id)
            node = nodes[node_id]
            kind = node['type']
            schema = schemas.get(kind)
            if not schema:
                raise ConversionError(f'Required ComfyUI node not installed: {kind}')
            fields = _input_schema(schema)
            vals = _widget_values(node, schema)
            inputs = {k: v for k, v in vals.items() if k.split('.')[0] in fields}
            for i, field in enumerate(node.get('inputs', [])):
                if field.get('link') is not None:
                    val = read_input(node, i)
                    if val is unconnected:
                        if field['name'] in schema.get('input', {}).get('required', {}):
                            raise ConversionError('Required subgraph input is disconnected.')
                        inputs.pop(field['name'], None)
                    else:
                        inputs[field['name']] = val
            for name, spec in fields.items():
                opts = spec[1] if len(spec) > 1 and isinstance(spec[1], dict) else {}
                if _seed_control(kind, name, opts):
                    ctrl = vals.get('control_after_generate', vals.get('fixed'))
                    if ctrl == 'randomize' and name in inputs and not isinstance(inputs[name], list):
                        random_seeds.add((prefix + node_id, name))
            output[prefix + node_id] = {'class_type': kind, 'inputs': inputs}

        for node_id, node in nodes.items():
            if node.get('mode', 0) in (2, 4):
                continue
            if node['type'] in definitions:
                if not any(s.get('links') for s in node.get('outputs', [])):
                    expand(definitions[node['type']], prefix + node_id + ':', lambda i: read_boundary(node, definitions[node['type']], i), stack + (node['type'],))
            elif schemas.get(node['type'], {}).get('output_node'):
                build(node_id)

        def resolve_output(slot):
            output_id = str(graph.get('outputNode', {}).get('id', -20))
            link = next((l for l in links.values() if l[2] == output_id and l[3] == slot), None)
            if not link:
                raise ConversionError('Subgraph output link missing.')
            return resolve(link[0], link[1])

        return resolve_output

    expand(workflow)
    if not output:
        raise ConversionError('Saved workflow has no executable output.')
    return output, sorted(random_seeds)


def exposed_parameters(prompt, schemas):
    result = {}
    for node_id, node in prompt.items():
        fields = _input_schema(schemas.get(node['class_type'], {}))
        for name, value in node['inputs'].items():
            if type(value) not in (str, int, float, bool):
                continue
            tts = node['class_type'].startswith('FB_Qwen3TTS')
            tts_text = tts and name in ('instruct', 'target_text')
            tts_choice = tts and name in ('language', 'speaker')
            prim_text = node['class_type'] in ('PrimitiveString', 'PrimitiveStringMultiline') and name == 'value'
            defn = fields.get(name, [])
            opts = defn[1] if len(defn) > 1 and isinstance(defn[1], dict) else {}
            asset = name in ASSET_FIELDS and (node['class_type'].startswith(('Load', 'VHS_Load')) or opts.get('image_upload') is True)
            if not asset and PRIVATE_FIELDS_RE.search(name):
                continue
            if isinstance(value, str) and name not in TEXT_FIELDS and name not in ('sampler_name', 'scheduler') and not asset and not tts_text and not tts_choice and not prim_text:
                continue
            spec = {'node': node_id, 'input': name, 'type': {str: 'string', int: 'integer', float: 'number', bool: 'boolean'}[type(value)]}
            if defn and defn[0] == 'FLOAT' and type(value) in (int, float):
                spec['type'] = 'number'
            if isinstance(value, str):
                spec['maxLength'] = 32000 if (name in TEXT_FIELDS or tts_text or prim_text) else 300
            if asset:
                spec['asset'] = True
            if type(value) in (int, float):
                for s_key, t_key in (('min', 'minimum'), ('max', 'maximum')):
                    if s_key in opts:
                        spec[t_key] = opts[s_key]
                if 'seed' in name:
                    spec.update(minimum=0, maximum=min(spec.get('maximum', 2**53 - 1), 2**53 - 1))
                if name == 'batch_size':
                    spec['maximum'] = min(spec.get('maximum', 8), 8)
                if name == 'steps':
                    spec['maximum'] = min(spec.get('maximum', 150), 150)
            if (name in ('sampler_name', 'scheduler') or tts_choice) and defn:
                choices = defn[0] if isinstance(defn[0], list) else opts.get('options')
                if choices:
                    spec['enum'] = choices
            alias = re.sub(r'[^a-z0-9_-]', '_', f'{name.lower()}_{node_id.lower()}')[:64]
            result[alias] = spec
    return result


class ComfyAdapter:
    """Loopback-only HTTP client for local ComfyUI."""

    def __init__(self, base_url):
        parsed = urllib.parse.urlsplit(base_url)
        if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost') or parsed.path not in ('', '/'):
            raise ValueError('comfy_url must be a loopback HTTP URL (127.0.0.1 or localhost).')
        self.base = base_url.rstrip('/')
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, route, body=None, timeout=15):
        data = None if body is None else json.dumps(body).encode('utf-8')
        req = urllib.request.Request(self.base + route, data=data, headers={'Content-Type': 'application/json'})
        try:
            with self.opener.open(req, timeout=timeout) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as err:
            err.close()
            raise ValueError(f'ComfyUI rejected request (HTTP {err.code}).') from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise ValueError('ComfyUI is offline on this host. Start ComfyUI and retry.') from None

    def status(self):
        q = self.request('/queue', timeout=3)
        return {
            'online': True,
            'running': len(q.get('queue_running', [])),
            'pending': len(q.get('queue_pending', [])),
        }

    def submit(self, prompt, client_id):
        res = self.request('/prompt', {'prompt': prompt, 'client_id': client_id}, timeout=20)
        if not isinstance(res.get('prompt_id'), str):
            raise ValueError('ComfyUI did not return a prompt_id.')
        return res['prompt_id']

    def history_status(self, history, prompt_id):
        if prompt_id not in history:
            return None
        item = history[prompt_id]
        st = item.get('status', {})
        if st.get('status_str') == 'error':
            return {'status': 'failed', 'error': 'ComfyUI workflow execution failed.', 'outputs': []}
        if st.get('completed'):
            outs = []
            seen = set()

            def visit(val):
                if isinstance(val, dict):
                    fname = val.get('filename')
                    sub = val.get('subfolder', '')
                    if isinstance(sub, str):
                        sub = sub.replace('\\', '/')
                    if val.get('type', 'output') == 'output' and isinstance(fname, str) and fname and _safe_rel(fname) and '/' not in fname and _safe_rel(sub):
                        key = (fname, sub)
                        if key not in seen:
                            seen.add(key)
                            outs.append({'filename': fname, 'subfolder': sub, 'type': 'output'})
                    for ch in val.values():
                        visit(ch)
                elif isinstance(val, list):
                    for ch in val:
                        visit(ch)

            visit(item.get('outputs', {}))
            return {'status': 'succeeded', 'outputs': outs}
        return None

    def inspect(self, prompt_id):
        route = '/history/' + urllib.parse.quote(prompt_id, safe='')
        res = self.history_status(self.request(route), prompt_id)
        if res:
            return res
        q = self.request('/queue')
        for key, state in (('queue_running', 'running'), ('queue_pending', 'queued')):
            if any(len(e) > 1 and e[1] == prompt_id for e in q.get(key, [])):
                return {'status': state}
        res = self.history_status(self.request(route), prompt_id)
        if res:
            return res
        return {'status': 'unknown', 'message': 'No queue/history entry found in ComfyUI.'}

    def cancel_pending(self, prompt_id):
        q = self.request('/queue')
        if any(len(e) > 1 and e[1] == prompt_id for e in q.get('queue_running', [])):
            raise ValueError('Running ComfyUI job cannot be interrupted globally.')
        if any(len(e) > 1 and e[1] == prompt_id for e in q.get('queue_pending', [])):
            self.request('/queue', {'delete': [prompt_id]})
            return True
        return False

    def download_output_bytes(self, item, max_bytes=256 * 1024 * 1024):
        query = urllib.parse.urlencode(item)
        with self.opener.open(self.base + '/view?' + query, timeout=60) as resp:
            data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError('ComfyUI output artifact exceeds size limit.')
        return data

    def upload_bytes(self, filename, raw_bytes):
        safe = re.sub(r'[^A-Za-z0-9_.-]', '_', pathlib.PurePosixPath(filename).name).lstrip('.')[:100]
        ext = pathlib.Path(safe).suffix.lower()
        if not safe or ext not in UPLOAD_EXTS:
            raise ValueError('Unsupported ComfyUI asset file type.')
        if len(raw_bytes) > 64 * 1024 * 1024:
            raise ValueError('Upload asset exceeds 64 MB limit.')
        boundary = 'gpumcp-' + uuid.uuid4().hex
        unique_name = uuid.uuid4().hex[:12] + '-' + safe
        body = (
            f'--{boundary}\r\n'
            f'Content-Disposition: form-data; name="image"; filename="{unique_name}"\r\n'
            f'Content-Type: application/octet-stream\r\n\r\n'.encode('utf-8')
            + raw_bytes
            + f'\r\n--{boundary}\r\nContent-Disposition: form-data; name="subfolder"\r\n\r\ngpu-mcp\r\n--{boundary}--\r\n'.encode('utf-8')
        )
        req = urllib.request.Request(
            self.base + '/upload/image',
            data=body,
            headers={'Content-Type': 'multipart/form-data; boundary=' + boundary},
        )
        with self.opener.open(req, timeout=60) as resp:
            val = json.load(resp)
        ref = '/'.join(filter(None, [val.get('subfolder'), val['name']]))
        return {'name': val['name'], 'subfolder': val.get('subfolder', ''), 'reference': ref}


class _ComfyJobLease:
    """Scheduler resident lease active until a ComfyUI job enters a terminal state."""

    def __init__(self, jobs, job_id):
        self._jobs = jobs
        self._job_id = job_id

    def poll(self):
        with self._jobs.cond:
            job = self._jobs.jobs.get(self._job_id)
            if not job or job.get('status') in self._jobs.TERMINAL:
                return 0
            return None


class ComfyEngine:
    """High-level ComfyUI engine integrated with ConfigStore, JobStore, ArtifactStore, and Scheduler."""

    def __init__(self, config_store, jobs, artifacts, scheduler):
        self.config_store = config_store
        self.jobs = jobs
        self.artifacts = artifacts
        self.scheduler = scheduler
        self.workflows_dir = self.config_store.data_dir / 'workflows'
        self.workflows_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._schemas = {}
        self._schema_at = 0.0
        self._schema_fail_until = 0.0
        self._lib_cache = {}
        self._prompt_ids = {}     # job_id -> {'prompt_id': str, 'peer_id': str, 'project_id': str|None}
        self._refresh_locks = {}  # job_id -> threading.Lock

    def _adapter(self):
        with self.config_store.lock:
            url = self.config_store.data.get('engines', {}).get('comfy_url', 'http://127.0.0.1:8188')
        return ComfyAdapter(url)

    def maybe_autostart(self):
        with self.config_store.lock:
            eng = self.config_store.data.get('engines', {})
            spec = eng.get('comfy_startup') or {}
            url = eng.get('comfy_url', 'http://127.0.0.1:8188')
        if not spec.get('enabled'):
            return
        try:
            if ComfyAdapter(url).status().get('online'):
                return
        except ValueError:
            pass
        root = pathlib.Path(spec.get('root', ''))
        python_exe = pathlib.Path(spec.get('python', ''))
        if not root.is_dir() or not python_exe.is_file() or not (root / 'main.py').is_file():
            return
        port = urllib.parse.urlsplit(url).port or 8188
        with socket.socket() as sock:
            sock.settimeout(1)
            if sock.connect_ex(('127.0.0.1', port)) == 0:
                return
        cmd = [str(python_exe), '-X', 'utf8', str(root / 'main.py'), '--listen', '127.0.0.1', '--port', str(port)]
        for k, flag in (('model_paths_config', '--extra-model-paths-config'), ('input_directory', '--input-directory'), ('output_directory', '--output-directory')):
            if spec.get(k) and pathlib.Path(spec[k]).exists():
                cmd += [flag, str(pathlib.Path(spec[k]).resolve())]
        log = self.config_store.data_dir / 'comfy-startup.log'
        flags = (subprocess.CREATE_NO_WINDOW | subprocess.DETACHED_PROCESS) if os.name == 'nt' else 0
        env = {
            k: v for k, v in os.environ.items()
            if not any(tok in k.upper() for tok in SENSITIVE_ENV_TOKENS)
        }
        env['PYTHONIOENCODING'] = 'utf-8'
        env['TZ'] = 'UTC'
        with log.open('ab') as stream:
            subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream, creationflags=flags)

    def status(self):
        try:
            return self._adapter().status()
        except ValueError:
            return {'online': False, 'running': 0, 'pending': 0}

    def _load_all_workflows(self):
        items = {}
        for f in sorted(self.workflows_dir.glob('*.json')):
            try:
                w = validate_workflow(json.loads(f.read_text(encoding='utf-8-sig')))
                items[w['id']] = {**w, 'source': 'imported', 'available': True}
            except Exception:
                pass

        with self.config_store.lock:
            folders = list(self.config_store.data.get('engines', {}).get('workflow_dirs') or [])
        if folders:
            adapter = self._adapter()
            with self._lock:
                schema_err = False
                now = time.monotonic()
                if now < self._schema_fail_until and not self._schemas:
                    schema_err = True
                elif now - self._schema_at >= 60 or not self._schemas:
                    try:
                        self._schemas = adapter.request('/object_info', timeout=30)
                        self._schema_at = now
                        self._schema_fail_until = 0.0
                        self._lib_cache.clear()
                    except ValueError:
                        self._schema_fail_until = now + 15.0
                        schema_err = True
                for idx, folder_raw in enumerate(folders):
                    root = pathlib.Path(folder_raw).resolve()
                    if not root.is_dir():
                        continue
                    for f in sorted(root.rglob('*.json'))[:500]:
                        if not f.is_file() or not f.resolve().is_relative_to(root):
                            continue
                        rel = f.relative_to(root).as_posix()
                        wid = 'local-' + hashlib.sha256(f'{idx}/{rel}'.encode()).hexdigest()[:16]
                        entry = {'id': wid, 'name': f.stem, 'description': 'Saved ComfyUI workflow.', 'source': 'library', 'available': False, 'parameters': {}}
                        try:
                            if schema_err:
                                raise ConversionError('Start ComfyUI to load saved workflows.')
                            st = f.stat()
                            if st.st_size > 16 * 1024 ** 2:
                                raise ConversionError('Workflow JSON exceeds 16 MB.')
                            ckey = (str(f), st.st_mtime_ns, st.st_size)
                            if ckey in self._lib_cache:
                                items.setdefault(wid, copy.deepcopy(self._lib_cache[ckey]))
                                continue
                            data = json.loads(f.read_text(encoding='utf-8-sig'))
                            if 'nodes' in data:
                                prompt, seeds = editor_to_prompt(data, self._schemas)
                            else:
                                prompt = copy.deepcopy(data.get('prompt', data))
                                seeds = []
                            entry.update(
                                prompt=prompt,
                                parameters=exposed_parameters(prompt, self._schemas),
                                random_seeds=seeds,
                                available=True,
                            )
                            self._lib_cache[ckey] = copy.deepcopy(entry)
                        except ConversionError as exc:
                            entry['unavailable_reason'] = str(exc)
                        except Exception:
                            entry['unavailable_reason'] = 'Workflow could not be converted.'
                        items.setdefault(wid, entry)
        return items

    def list_workflows(self, *, query=None, name=None, full=False):
        items = self._load_all_workflows()
        rows = sorted(items.values(), key=lambda w: w['id'])
        if name:
            matches = [w for w in rows if w['id'] == name or w.get('name') == name]
            return {
                'workflows': [
                    {k: w[k] for k in ('id', 'name', 'description', 'available', 'unavailable_reason', 'parameters', 'source') if k in w}
                    for w in matches
                ]
            }
        q = (query or '').strip().lower()
        if q:
            rows = [w for w in rows if q in (w['id'] + ' ' + w.get('name', '')).lower()]
        if full:
            return {
                'workflows': [
                    {k: w[k] for k in ('id', 'name', 'description', 'available', 'unavailable_reason', 'parameters', 'source') if k in w}
                    for w in rows[:50]
                ],
                'total': len(rows),
            }
        return {
            'workflows': [
                {k: w[k] for k in ('id', 'name', 'available', 'unavailable_reason') if k in w}
                for w in rows[:100]
            ],
            'total': len(rows),
        }

    def import_workflow(self, workflow_dict, *, replace=False):
        wf = validate_workflow(workflow_dict)
        target = self.workflows_dir / f'{wf["id"]}.json'
        if target.exists() and not replace:
            raise ValueError('Workflow id already exists; set replace=true to overwrite.')
        atomic_write_json(target, wf)
        return {'imported': wf['id']}

    def upload_asset(self, filename, raw_bytes):
        return self._adapter().upload_bytes(filename, raw_bytes)

    def upload_base64(self, filename, content_base64):
        raw = base64.b64decode(content_base64, validate=True)
        return self.upload_asset(filename, raw)

    def submit_workflow(self, workflow_id, parameters=None, *, project_id=None, request_id=None, peer_id='local'):
        items = self._load_all_workflows()
        wf = items.get(workflow_id)
        if not wf:
            raise ValueError(f'Unknown workflow_id: {workflow_id}')
        if not wf.get('available', True):
            raise ValueError(wf.get('unavailable_reason', 'Workflow is currently unavailable.'))
        prompt = apply_parameters(wf, parameters or {})
        job, created = self.jobs.create(
            engine='comfyui',
            operation='run_workflow',
            project_id=project_id,
            peer_id=peer_id,
            arguments={'workflow_id': workflow_id, 'parameters': parameters or {}},
            request_id=request_id,
            max_active=self.scheduler.queue_limit(),
        )
        if not created:
            return self.jobs.public(job)

        job_id = job['id']
        sched_key = ('comfyui', 'comfyui', job_id)
        adapter = self._adapter()
        try:
            with self.scheduler.operation(('comfyui', 'submit'), sched_key, engine='comfyui', busy_timeout=5):
                prompt_id = adapter.submit(prompt, 'gpu-mcp-' + job_id)
                self.scheduler.track(sched_key, _ComfyJobLease(self.jobs, job_id))
        except Exception as exc:
            self.jobs.update(job_id, status='failed', error=redact_text(str(exc)))
            raise

        with self._lock:
            self._prompt_ids[job_id] = {
                'prompt_id': prompt_id,
                'peer_id': str(peer_id or 'local'),
                'project_id': project_id,
            }
        self.jobs.update(job_id, status='queued')
        self.jobs.register_hooks(
            job_id,
            on_refresh=self._refresh_job,
            on_cancel=self._cancel_job,
        )
        return self.jobs.get(job_id, peer_id=peer_id, refresh=False)

    def _refresh_job(self, job_id):
        with self._lock:
            if job_id not in self._prompt_ids:
                return
            rlock = self._refresh_locks.setdefault(job_id, threading.Lock())
        with rlock:
            with self._lock:
                info = self._prompt_ids.get(job_id)
            if not info:
                return
            with self.jobs.cond:
                cur = self.jobs.jobs.get(job_id)
                if not cur or cur.get('status') in self.jobs.TERMINAL:
                    with self._lock:
                        self._prompt_ids.pop(job_id, None)
                        self._refresh_locks.pop(job_id, None)
                    return

            adapter = self._adapter()
            st = adapter.inspect(info['prompt_id'])
            status = st.get('status')
            if status in ('queued', 'running'):
                self.jobs.update(job_id, status=status)
            elif status == 'failed':
                with self._lock:
                    self._prompt_ids.pop(job_id, None)
                    self._refresh_locks.pop(job_id, None)
                self.jobs.update(job_id, status='failed', error=st.get('error', 'ComfyUI execution failed.'))
                self.scheduler.notify()
            elif status == 'unknown':
                with self._lock:
                    self._prompt_ids.pop(job_id, None)
                    self._refresh_locks.pop(job_id, None)
                self.jobs.update(job_id, status='failed', error='ComfyUI prompt was lost or ComfyUI restarted.')
                self.scheduler.notify()
            elif status == 'succeeded':
                try:
                    art_list = []
                    for out_item in st.get('outputs', []):
                        raw = adapter.download_output_bytes(out_item)
                        art = self.artifacts.register_bytes(
                            raw, out_item['filename'],
                            peer_id=info['peer_id'], project_id=info['project_id'],
                            job_id=job_id, strip_png=True,
                        )
                        art_list.append(art)
                    self.jobs.update(
                        job_id,
                        status='succeeded',
                        result={'artifact_count': len(art_list)},
                        artifacts=art_list,
                    )
                except Exception as exc:
                    self.jobs.update(job_id, status='failed', error=redact_text(str(exc)))
                finally:
                    with self._lock:
                        self._prompt_ids.pop(job_id, None)
                        self._refresh_locks.pop(job_id, None)
                    self.scheduler.notify()

    def _cancel_job(self, job_id):
        with self._lock:
            info = self._prompt_ids.get(job_id)
        if info:
            try:
                self._adapter().cancel_pending(info['prompt_id'])
            except ValueError as exc:
                if 'cannot be interrupted' in str(exc).lower():
                    raise
                # ComfyUI is offline/unreachable; allow clearing the dead job & lease cleanly.
            with self._lock:
                self._prompt_ids.pop(job_id, None)
                self._refresh_locks.pop(job_id, None)
            self.scheduler.notify()
