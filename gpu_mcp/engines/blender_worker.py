"""Managed Blender worker executed inside the isolated Blender process."""
import ast
import builtins
import contextlib
import importlib.util
import io
import json
import math
import os
import pathlib
import shutil
import sys
import traceback

import bpy
from mathutils import Vector

BLOCKED_MODULES = frozenset({
    'ctypes', 'subprocess', 'socket', 'http', 'urllib', 'requests', 'httpx', 'ssl',
    'ftplib', 'smtplib', 'telnetlib', 'webbrowser', 'winreg', 'msvcrt', '_winapi',
    'multiprocessing', 'pty', 'fcntl', 'paramiko', 'aiohttp', 'websockets', 'asyncio',
})
BLOCKED_ATTRS = frozenset({
    'system', 'popen', 'startfile', 'spawnl', 'spawnle', 'spawnlp', 'spawnlpe',
    'spawnv', 'spawnve', 'spawnvp', 'spawnvpe', 'execl', 'execle', 'execlp',
    'execlpe', 'execv', 'execve', 'execvp', 'execvpe', 'expanduser', 'home', 'import_module',
    'getnode', 'gethostname', 'getfqdn', 'getuser', 'getlogin',
})


class _Capture:
    def __init__(self):
        self.text = ''
        self.truncated = False

    def write(self, val):
        val = str(val)
        left = 8192 - len(self.text)
        self.text += val[:max(0, left)]
        self.truncated |= len(val) > left
        return len(val)

    def flush(self):
        pass


def _bounded(val, depth=0):
    if depth > 8:
        return '[depth-limit]'
    if isinstance(val, dict):
        return {str(k)[:120]: _bounded(v, depth + 1) for k, v in list(val.items())[:100]}
    if isinstance(val, (list, tuple)):
        return [_bounded(v, depth + 1) for v in val[:100]]
    if isinstance(val, str):
        return val[:8192]
    if val is None or type(val) in (bool, int, float):
        return val
    return '[non-JSON]'


def _diagnostic(error, root):
    frames = []
    for frame in traceback.extract_tb(error.__traceback__)[-5:]:
        fp = pathlib.Path(frame.filename)
        try:
            name = fp.resolve().relative_to(root).as_posix()
        except ValueError:
            name = '<script>' if frame.filename == '<remote-blender>' else '<library>'
        frames.append({'file': name, 'line': frame.lineno, 'function': frame.name})
    return {
        'type': type(error).__name__,
        'message': str(error)[:2000],
        'line': getattr(error, 'lineno', None),
        'frames': frames,
    }


def _check_inline_code(code):
    try:
        tree = ast.parse(code, '<remote-blender>', 'exec')
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split('.')[0]
                if top in BLOCKED_MODULES:
                    raise PermissionError(f'Module blocked in Blender script: {top}')
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or '').split('.')[0]
            if top in BLOCKED_MODULES:
                raise PermissionError(f'Module blocked in Blender script: {top}')
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name) and fn.id == '__import__':
                raise PermissionError('Dynamic __import__ is blocked in Blender script.')
            if isinstance(fn, ast.Attribute) and fn.attr in BLOCKED_ATTRS:
                raise PermissionError(f'Blocked call in Blender script: {fn.attr}')


@contextlib.contextmanager
def _project_write_guard(project_root, extra_roots=()):
    write_roots = [project_root.resolve(), *(pathlib.Path(r).resolve() for r in extra_roots if r)]
    read_candidates = list(write_roots)
    for raw in (
        pathlib.Path(sys.executable).resolve().parent,
        sys.prefix,
        sys.base_prefix,
        getattr(sys, 'exec_prefix', None),
        getattr(sys, 'base_exec_prefix', None),
        os.environ.get('BLENDER_SYSTEM_SCRIPTS'),
        SPOOL / 'tmp',
    ):
        if raw:
            try:
                read_candidates.append(pathlib.Path(raw).resolve())
            except OSError:
                pass
    for kind in ('LOCAL', 'SYSTEM', 'USER'):
        try:
            rp = bpy.utils.resource_path(kind)
            if rp:
                read_candidates.append(pathlib.Path(rp).resolve())
        except Exception:
            pass
    read_roots = list(dict.fromkeys(read_candidates))

    orig_open = builtins.open
    orig_io_open = io.open
    orig_fileio = io.FileIO
    orig_os_open = os.open
    orig_mkdir = os.mkdir
    orig_makedirs = os.makedirs
    orig_replace = os.replace
    orig_rename = os.rename
    orig_remove = os.remove
    orig_unlink = os.unlink
    orig_rmdir = os.rmdir
    orig_listdir = os.listdir
    orig_scandir = os.scandir
    orig_link = os.link
    orig_symlink = os.symlink
    orig_rmtree = shutil.rmtree

    def _resolve_target(target):
        p = pathlib.Path(os.fsdecode(target) if isinstance(target, bytes) else os.fspath(target))
        if not p.is_absolute():
            p = pathlib.Path(os.getcwd()) / p
        return p.resolve()

    def _ok_write(target):
        res = _resolve_target(target)
        return any(res == b or res.is_relative_to(b) for b in write_roots)

    def _ok_read(target):
        res = _resolve_target(target)
        return any(res == b or res.is_relative_to(b) for b in read_roots)

    def _check_open_target(file, mode):
        is_write = any(f in str(mode) for f in ('w', 'a', 'x', '+'))
        if is_write:
            if not _ok_write(file):
                raise PermissionError('Writing outside the approved workspace directory is blocked.')
        elif not _ok_read(file):
            raise PermissionError('Reading outside the approved workspace directory is blocked.')

    def g_open(file, mode='r', *a, **kw):
        if isinstance(file, (str, bytes, os.PathLike)):
            _check_open_target(file, mode)
        return orig_open(file, mode, *a, **kw)

    class _GuardedFileIO(orig_fileio):
        def __init__(self, file, mode='r', closefd=True, opener=None):
            if isinstance(file, (str, bytes, os.PathLike)):
                _check_open_target(file, mode)
            super().__init__(file, mode=mode, closefd=closefd, opener=opener)

    def g_os_open(path, flags, *a, **kw):
        write_mask = (
            os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        )
        if flags & write_mask:
            if not _ok_write(path):
                raise PermissionError('Writing outside the approved workspace directory is blocked.')
        elif not _ok_read(path):
            raise PermissionError('Reading outside the approved workspace directory is blocked.')
        return orig_os_open(path, flags, *a, **kw)

    def g_write_one(fn):
        def _inner(*a, **kw):
            target = a[0] if a else kw.get('path')
            if target is not None and not _ok_write(target):
                raise PermissionError('Filesystem mutation outside the approved workspace directory is blocked.')
            return fn(*a, **kw)
        return _inner

    def g_write_two(fn):
        def _inner(*a, **kw):
            src = a[0] if len(a) > 0 else kw.get('src')
            dst = a[1] if len(a) > 1 else kw.get('dst')
            if (src is not None and not _ok_write(src)) or (dst is not None and not _ok_write(dst)):
                raise PermissionError('Filesystem mutation outside the approved workspace directory is blocked.')
            return fn(*a, **kw)
        return _inner

    def g_read_dir(fn):
        def _inner(*a, **kw):
            target = a[0] if a else kw.get('path', '.')
            if isinstance(target, (str, bytes, os.PathLike)) and not _ok_read(target):
                raise PermissionError('Directory listing outside the approved workspace directory is blocked.')
            return fn(*a, **kw)
        return _inner

    def g_no_links(*a, **kw):
        raise PermissionError('Creating links is blocked in Blender scripts.')

    builtins.open = g_open
    io.open = g_open
    io.FileIO = _GuardedFileIO
    os.open = g_os_open
    os.mkdir = g_write_one(orig_mkdir)
    os.makedirs = g_write_one(orig_makedirs)
    os.replace = g_write_two(orig_replace)
    os.rename = g_write_two(orig_rename)
    os.remove = g_write_one(orig_remove)
    os.unlink = g_write_one(orig_unlink)
    os.rmdir = g_write_one(orig_rmdir)
    os.listdir = g_read_dir(orig_listdir)
    os.scandir = g_read_dir(orig_scandir)
    os.link = g_no_links
    os.symlink = g_no_links
    shutil.rmtree = g_write_one(orig_rmtree)
    try:
        yield
    finally:
        builtins.open = orig_open
        io.open = orig_io_open
        io.FileIO = orig_fileio
        os.open = orig_os_open
        os.mkdir = orig_mkdir
        os.makedirs = orig_makedirs
        os.replace = orig_replace
        os.rename = orig_rename
        os.remove = orig_remove
        os.unlink = orig_unlink
        os.rmdir = orig_rmdir
        os.listdir = orig_listdir
        os.scandir = orig_scandir
        os.link = orig_link
        os.symlink = orig_symlink
        shutil.rmtree = orig_rmtree


def _ensure_vrm():
    import addon_utils
    for module in ('bl_ext.user_default.vrm', 'bl_ext.blender_org.vrm', 'io_scene_vrm'):
        try:
            if importlib.util.find_spec(module) is None:
                continue
            if not addon_utils.check(module)[1]:
                addon_utils.enable(module, default_set=True, persistent=True)
            if not addon_utils.check(module)[1]:
                continue
            if module not in bpy.context.preferences.addons:
                pref = bpy.context.preferences.addons.new()
                pref.module = module
            bpy.ops.import_scene.vrm.get_rna_type()
            bpy.ops.export_scene.vrm.get_rna_type()
            return True
        except Exception:
            traceback.print_exc()
    return False


bpy.context.preferences.use_preferences_save = False
settings = json.loads(pathlib.Path(sys.argv[sys.argv.index('--') + 1]).read_text(encoding='utf-8'))
ROOT = pathlib.Path(settings['project']).resolve()
SPOOL = pathlib.Path(settings['spool'])
OUT = pathlib.Path(settings['outputs']).resolve()
SPOOL.mkdir(parents=True, exist_ok=True)
OUT.mkdir(parents=True, exist_ok=True)


def _local_file(value, suffixes):
    if not isinstance(value, str) or '\\' in value or ':' in value or value.startswith('/') or any(p in ('..', '.', '') for p in value.split('/')):
        raise ValueError('Invalid project-relative file path.')
    p = (ROOT / value).resolve()
    if not p.is_relative_to(ROOT) or p.suffix.lower() not in suffixes:
        raise ValueError('File is outside project or unsupported suffix.')
    return p


def _vec(value):
    if not isinstance(value, list) or len(value) != 3 or not all(type(x) in (int, float) and math.isfinite(x) and abs(x) <= 1e6 for x in value):
        raise ValueError('Invalid 3D vector.')
    return value


def _obj_info(obj):
    return {
        'name': obj.name,
        'type': obj.type,
        'location': list(obj.location),
        'rotation': list(obj.rotation_euler),
        'scale': list(obj.scale),
    }


def _execute(command, args, job_id, out_dir=None):
    out_root = pathlib.Path(out_dir).resolve() if out_dir else OUT
    out_root.mkdir(parents=True, exist_ok=True)

    if command == 'batch':
        results = []
        artifacts = []
        for idx, step in enumerate(args['steps']):
            tmp = SPOOL / f'{job_id}.progress.tmp'
            tmp.write_text(json.dumps({'completed': idx, 'total': len(args['steps']), 'operation': step['operation']}), encoding='utf-8')
            tmp.replace(SPOOL / f'{job_id}.progress.json')
            try:
                val = _execute(step['operation'], step.get('arguments') or {}, f'{job_id}-{idx}', out_dir=out_root)
                failed = val.get('executed') is False
                results.append({'index': idx, 'operation': step['operation'], 'status': 'failed' if failed else 'succeeded', 'result': val})
                artifacts.extend(val.get('artifacts', []))
                if val.get('artifact'):
                    artifacts.append(val['artifact'])
                if failed and not args.get('continue_on_error', False):
                    break
            except Exception as err:
                results.append({'index': idx, 'operation': step['operation'], 'status': 'failed', 'diagnostic': _diagnostic(err, ROOT)})
                if not args.get('continue_on_error', False):
                    break
        return {
            'steps': _bounded(results),
            'completed': len(results),
            'total': len(args['steps']),
            'partial_success': any(x['status'] == 'failed' for x in results),
            'artifacts': artifacts,
        }

    if command == 'viewport_capture':
        target = out_root / f'{job_id}.png'
        scene = bpy.context.scene
        prev = (scene.render.filepath, scene.render.resolution_x, scene.render.resolution_y, scene.render.resolution_percentage, scene.render.image_settings.file_format)
        try:
            scene.render.filepath = str(target)
            scene.render.resolution_x = args.get('width', 1280)
            scene.render.resolution_y = args.get('height', 720)
            scene.render.resolution_percentage = 100
            scene.render.image_settings.file_format = 'PNG'
            for win in bpy.context.window_manager.windows:
                for area in win.screen.areas:
                    if area.type != 'VIEW_3D':
                        continue
                    region = next((r for r in area.regions if r.type == 'WINDOW'), None)
                    if region:
                        with bpy.context.temp_override(window=win, area=area, region=region):
                            bpy.ops.render.opengl(write_still=True, view_context=True)
                        return {'artifact': target.name, 'capture': 'viewport'}
            raise ValueError('No 3D viewport available in managed Blender.')
        finally:
            scene.render.filepath, scene.render.resolution_x, scene.render.resolution_y, scene.render.resolution_percentage, scene.render.image_settings.file_format = prev

    if command in ('execute_code', 'run_script'):
        code = args['code'] if command == 'execute_code' else _local_file(args['path'], {'.py'}).read_text(encoding='utf-8-sig')
        ns = {
            '__name__': '__main__',
            '__file__': str(ROOT / args['path']) if command == 'run_script' else '<remote-blender>',
            'bpy': bpy,
            'project_root': ROOT,
            'parameters': args.get('parameters') or {},
        }
        prev_argv = list(sys.argv)
        prev_cwd = os.getcwd()
        try:
            os.chdir(ROOT)
            sys.argv = [ns['__file__'], *(args.get('user_args') or [])]
            cap = _Capture()
            try:
                _check_inline_code(code)
                with _project_write_guard(ROOT, (out_root,)), contextlib.redirect_stdout(cap), contextlib.redirect_stderr(cap):
                    exec(compile(code, ns['__file__'], 'exec'), ns, ns)
            except Exception as err:
                return {'executed': False, 'diagnostic': _diagnostic(err, ROOT), 'messages': cap.text, 'messages_truncated': cap.truncated}
            arts = []
            for idx, name in enumerate(args.get('output_paths') or []):
                fp = _local_file(name, {'.png', '.jpg', '.jpeg', '.webp', '.glb', '.gltf', '.obj', '.vrm', '.blend', '.mp4', '.json', '.wav', '.fbx', '.abc'})
                if not fp.is_file():
                    raise ValueError(f'Declared output file missing: {name}')
                dst = out_root / f'{job_id}-output-{idx}{fp.suffix.lower()}'
                shutil.copyfile(fp, dst)
                arts.append(dst.name)
            return {'executed': True, 'result': _bounded(ns.get('result')), 'messages': cap.text, 'messages_truncated': cap.truncated, 'artifacts': arts}
        finally:
            sys.argv = prev_argv
            os.chdir(prev_cwd)

    if command == 'scene_info':
        vrm_ok = _ensure_vrm()
        return {
            'objects': [_obj_info(o) for o in list(bpy.context.scene.objects)[:500]],
            'object_count': len(bpy.context.scene.objects),
            'capabilities': {'vrm_import': vrm_ok, 'vrm_export': vrm_ok},
        }

    if command == 'open':
        fp = _local_file(args['path'], {'.blend'})
        bpy.ops.wm.open_mainfile(filepath=str(fp), load_ui=False, use_scripts=False)
        return {'opened': args['path']}

    if command == 'save':
        fp = _local_file(args['path'], {'.blend'})
        fp.parent.mkdir(parents=True, exist_ok=True)
        if fp.exists() and not args.get('replace', False):
            raise ValueError('File exists; pass replace=true to overwrite.')
        bpy.ops.wm.save_as_mainfile(filepath=str(fp), check_existing=False)
        return {'saved': args['path']}

    if command == 'create_primitive':
        kinds = {
            'cube': bpy.ops.mesh.primitive_cube_add,
            'sphere': bpy.ops.mesh.primitive_uv_sphere_add,
            'plane': bpy.ops.mesh.primitive_plane_add,
            'cylinder': bpy.ops.mesh.primitive_cylinder_add,
            'cone': bpy.ops.mesh.primitive_cone_add,
            'torus': bpy.ops.mesh.primitive_torus_add,
            'monkey': bpy.ops.mesh.primitive_monkey_add,
        }
        if args.get('kind') not in kinds:
            raise ValueError(f'Unsupported primitive; choose from {", ".join(sorted(kinds))}')
        kinds[args['kind']]()
        obj = bpy.context.object
        obj.name = args.get('name', 'Object')[:120]
        for k in ('location', 'scale', 'rotation'):
            if k in args:
                setattr(obj, 'rotation_euler' if k == 'rotation' else k, _vec(args[k]))
        return _obj_info(obj)

    if command in ('set_transform', 'set_material', 'delete_object'):
        obj = bpy.data.objects.get(args['name'])
        if obj is None:
            raise ValueError(f'Object not found: {args["name"]}')
        if command == 'delete_object':
            bpy.data.objects.remove(obj, do_unlink=True)
            return {'deleted': True}
        if command == 'set_transform':
            for k in ('location', 'scale', 'rotation'):
                if k in args:
                    setattr(obj, 'rotation_euler' if k == 'rotation' else k, _vec(args[k]))
            return _obj_info(obj)
        color = args['color']
        if not isinstance(color, list) or len(color) != 4 or any(type(x) not in (int, float) or not (0 <= x <= 1) for x in color):
            raise ValueError('color must be [r, g, b, a] with values 0..1.')
        mat = bpy.data.materials.new(name='GpuMcpMaterial')
        mat.diffuse_color = color
        mat.use_nodes = True
        bsdf = mat.node_tree.nodes.get('Principled BSDF')
        bsdf.inputs['Base Color'].default_value = color
        for k, label in (('roughness', 'Roughness'), ('metallic', 'Metallic')):
            if k in args:
                bsdf.inputs[label].default_value = float(args[k])
        if not hasattr(obj.data, 'materials'):
            raise ValueError('Object does not support materials.')
        obj.data.materials.clear()
        obj.data.materials.append(mat)
        return {'material_applied': True}

    if command == 'set_camera':
        cam = bpy.context.scene.camera
        if not cam:
            data = bpy.data.cameras.new('GpuMcpCamera')
            cam = bpy.data.objects.new('GpuMcpCamera', data)
            bpy.context.collection.objects.link(cam)
            bpy.context.scene.camera = cam
        cam.location = _vec(args['location'])
        target = Vector(_vec(args.get('target', [0, 0, 0])))
        cam.rotation_euler = (target - cam.location).to_track_quat('-Z', 'Y').to_euler()
        cam.data.lens = float(args.get('lens', 50))
        return {'camera_updated': True}

    if command == 'render':
        scene = bpy.context.scene
        eng = args.get('engine', 'cycles')
        if eng == 'cycles':
            if 'cycles' not in bpy.context.preferences.addons:
                bpy.ops.preferences.addon_enable(module='cycles')
            scene.render.engine = 'CYCLES'
            prefs = bpy.context.preferences.addons['cycles'].preferences
            prefs.compute_device_type = 'OPTIX'
            prefs.get_devices()
            devs = [d for d in prefs.devices if d.type == 'OPTIX']
            if not devs:
                prefs.compute_device_type = 'CUDA'
                prefs.get_devices()
                devs = [d for d in prefs.devices if d.type == 'CUDA']
            if not devs:
                raise ValueError('GPU Cycles rendering device is unavailable.')
            for d in prefs.devices:
                d.use = d in devs
            scene.cycles.device = 'GPU'
            scene.cycles.samples = int(args.get('samples', 32))
        else:
            for cand in ('BLENDER_EEVEE_NEXT', 'BLENDER_EEVEE'):
                try:
                    scene.render.engine = cand
                    break
                except TypeError:
                    continue
            else:
                raise ValueError('EEVEE renderer is unavailable.')
        scene.render.resolution_x = int(args.get('width', 1280))
        scene.render.resolution_y = int(args.get('height', 720))
        scene.render.resolution_percentage = 100
        scene.render.use_compositing = False
        scene.render.image_settings.file_format = 'PNG'
        scene.render.filepath = str(out_root / f'{job_id}.png')
        bpy.ops.render.render(write_still=True)
        return {'artifact': f'{job_id}.png', 'hardware_render': True}

    if command == 'import_asset':
        fp = _local_file(args['path'], {'.glb', '.gltf', '.obj', '.ply', '.stl', '.vrm'})
        suf = fp.suffix.lower()
        if suf == '.vrm':
            if not _ensure_vrm() or 'FINISHED' not in bpy.ops.import_scene.vrm(filepath=str(fp)):
                raise ValueError('VRM import failed; ensure VRM Add-on is installed.')
        elif suf in ('.glb', '.gltf'):
            bpy.ops.import_scene.gltf(filepath=str(fp))
        elif suf == '.obj':
            bpy.ops.wm.obj_import(filepath=str(fp))
        elif suf == '.ply':
            bpy.ops.wm.ply_import(filepath=str(fp))
        else:
            bpy.ops.wm.stl_import(filepath=str(fp))
        return {'imported': args['path']}

    if command == 'export_asset':
        fp = _local_file(args['path'], {'.glb', '.obj', '.vrm'})
        fp.parent.mkdir(parents=True, exist_ok=True)
        if fp.exists() and not args.get('replace', False):
            raise ValueError('File exists; pass replace=true to overwrite.')
        suf = fp.suffix.lower()
        if suf == '.vrm':
            if not _ensure_vrm() or 'FINISHED' not in bpy.ops.export_scene.vrm(filepath=str(fp)):
                raise ValueError('VRM export failed; ensure VRM Add-on is installed.')
        elif suf == '.glb':
            bpy.ops.export_scene.gltf(filepath=str(fp), export_format='GLB', export_yup=True)
        else:
            bpy.ops.wm.obj_export(filepath=str(fp))
        return {'exported': args['path']}

    raise ValueError(f'Unsupported Blender operation: {command}')


def _service_tick():
    for req_file in sorted(SPOOL.glob('*.request.json')):
        job_id = req_file.name.split('.')[0]
        claimed = req_file.with_suffix('.running')
        req_file.replace(claimed)
        try:
            req = json.loads(claimed.read_text(encoding='utf-8'))
            req_out = req.get('output_dir') or str(OUT)
            res = {'ok': True, 'result': _execute(req['command'], req.get('arguments') or {}, job_id, out_dir=req_out)}
        except Exception as err:
            traceback.print_exc()
            res = {'ok': False, 'error': str(err)[:500], 'diagnostic': _diagnostic(err, ROOT)}
        finally:
            claimed.unlink(missing_ok=True)
        dst = SPOOL / f'{job_id}.response.json'
        tmp = dst.with_suffix('.tmp')
        tmp.write_text(json.dumps(res, ensure_ascii=False), encoding='utf-8')
        tmp.replace(dst)
    return 0.1


bpy.app.timers.register(_service_tick, first_interval=0.2, persistent=True)
(SPOOL / 'ready.json').write_text(json.dumps({'ready': True}), encoding='utf-8')
