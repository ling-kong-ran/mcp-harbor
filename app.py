#!/usr/bin/env python3
"""GPU MCP v2 — Single unified host daemon and CLI."""
import argparse
import json
import logging
import logging.handlers
import os
import pathlib
import subprocess
import sys
import time
import webbrowser

from gpu_mcp import ALL_MODULES, __version__
from gpu_mcp.config import ConfigStore, InstanceLock, default_config_path, import_from_v1
from gpu_mcp.runtime import GpuMcpRuntime
from gpu_mcp.server import GpuMcpServer


def _cmd_serve(args):
    if sys.stdout is None:
        sys.stdout = open(os.devnull, 'w', encoding='utf-8')
    if sys.stderr is None:
        sys.stderr = open(os.devnull, 'w', encoding='utf-8')
    cfg_path = pathlib.Path(args.config) if args.config else default_config_path()
    runtime = GpuMcpRuntime(cfg_path)
    if args.port is not None:
        runtime.config_store.data['port'] = args.port

    lock = InstanceLock(runtime.config_store.data_dir)
    lock.acquire()

    log_file = runtime.config_store.data_dir / 'gpu-mcp.log'
    handler = logging.handlers.RotatingFileHandler(log_file, maxBytes=2 * 1024 * 1024, backupCount=3, encoding='utf-8')
    logging.basicConfig(level=logging.INFO, handlers=[handler], format='%(asctime)s %(levelname)s %(message)s')

    server = GpuMcpServer(runtime)
    runtime.start_background()
    bind = server.sync_listeners()
    admin_url = server.start_admin(port=args.admin_port)

    logging.info('GPU MCP v%s ready | Admin UI: %s | Listeners: %s', __version__, admin_url, bind['listening'])
    print(f'GPU MCP v{__version__} ready', flush=True)
    print(f'  Admin UI : {admin_url}', flush=True)
    if bind['listening']:
        for ip in bind['listening']:
            print(f'  MCP HTTP : http://{ip}:{bind["port"]}/mcp', flush=True)
    else:
        print('  MCP HTTP : (no peers configured yet — open Admin UI or run `python app.py add-peer`)', flush=True)
    if bind['errors']:
        for ip, err in bind['errors'].items():
            print(f'  WARNING  : could not bind {ip}:{bind["port"]} ({err})', file=sys.stderr, flush=True)

    if not args.no_open:
        try:
            webbrowser.open(admin_url)
        except Exception:
            pass

    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        runtime.shutdown()
        lock.release()


def _cmd_import_v1(args):
    cfg_path = pathlib.Path(args.config) if args.config else default_config_path()
    imported = import_from_v1(args.v1_config or None)
    store = ConfigStore(cfg_path)
    with store.lock:
        store.data['engines'].update(imported['engines'])
        store.save()
    configured = [k for k, v in store.data['engines'].items() if k.endswith('_executable') and v]
    print(f'Imported {len(configured)} engine path(s) & ComfyUI settings into {cfg_path} (no host projects imported)')


def _cmd_add_peer(args):
    cfg_path = pathlib.Path(args.config) if args.config else default_config_path()
    store = ConfigStore(cfg_path)
    mods = [m.strip() for m in args.modules.split(',') if m.strip()] if args.modules else list(ALL_MODULES)
    peer = store.upsert_peer({
        'id': args.id,
        'name': args.name or args.id,
        'peer_ip': args.peer_ip,
        'listen_ip': args.listen_ip,
        'network_type': args.type,
        'allowed_modules': mods,
        'allow_scripts': bool(args.allow_scripts),
        'token': args.token or '',
        'enabled': True,
    })
    port = store.data.get('port', 18780)
    print(json.dumps({
        'saved_peer': peer['id'],
        'mcp_url': f'http://{peer["listen_ip"]}:{port}/mcp',
        'token': peer['token'],
        'allowed_modules': peer['allowed_modules'],
        'allow_scripts': peer['allow_scripts'],
    }, ensure_ascii=False, indent=2))


def _autostart_target():
    if os.name == 'nt':
        appdata = pathlib.Path(os.environ.get('APPDATA') or (pathlib.Path.home() / 'AppData/Roaming'))
        return appdata / 'Microsoft/Windows/Start Menu/Programs/Startup/GPU MCP v2.vbs'
    if sys.platform == 'darwin':
        return pathlib.Path.home() / 'Library/LaunchAgents/com.gpumcp.server.plist'
    return pathlib.Path.home() / '.config/systemd/user/gpu-mcp.service'


def _cmd_install_autostart(args):
    app_file = pathlib.Path(__file__).resolve()
    target = _autostart_target()
    target.parent.mkdir(parents=True, exist_ok=True)
    extra = f' --config "{pathlib.Path(args.config).resolve()}"' if args.config else ''

    if os.name == 'nt':
        py_exe = pathlib.Path(sys.executable).resolve()
        pyw = py_exe.with_name('pythonw.exe')
        launcher = pyw if pyw.is_file() else py_exe
        cmd_str = f'"{launcher}" "{app_file}" --no-open{extra}'.replace('"', '""')
        vbs = (
            'Set sh = CreateObject("WScript.Shell")\r\n'
            f'sh.CurrentDirectory = "{str(app_file.parent).replace(chr(34), chr(34) * 2)}"\r\n'
            f'sh.Run "{cmd_str}", 0, False\r\n'
        )
        target.write_text(vbs, encoding='utf-8')
        print(f'Installed Windows Startup launcher: {target}')
    elif sys.platform == 'darwin':
        py_exe = str(pathlib.Path(sys.executable).resolve())
        prog_args = [py_exe, str(app_file), '--no-open']
        if args.config:
            prog_args += ['--config', str(pathlib.Path(args.config).resolve())]
        args_xml = '\n'.join(f'    <string>{a}</string>' for a in prog_args)
        plist = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            '  <key>Label</key><string>com.gpumcp.server</string>\n'
            f'  <key>WorkingDirectory</key><string>{app_file.parent}</string>\n'
            f'  <key>ProgramArguments</key><array>\n{args_xml}\n  </array>\n'
            '  <key>RunAtLoad</key><true/>\n'
            '  <key>KeepAlive</key><true/>\n'
            '</dict></plist>\n'
        )
        target.write_text(plist, encoding='utf-8')
        subprocess.run(['launchctl', 'load', '-w', str(target)], check=False)
        print(f'Installed macOS LaunchAgent: {target}')
    else:
        py_exe = str(pathlib.Path(sys.executable).resolve())
        unit = (
            '[Unit]\nDescription=GPU MCP v2 Service\nAfter=network.target\n\n'
            '[Service]\nType=simple\n'
            f'WorkingDirectory={app_file.parent}\n'
            f'ExecStart="{py_exe}" "{app_file}" --no-open{extra}\n'
            'Restart=on-failure\nRestartSec=5\n\n'
            '[Install]\nWantedBy=default.target\n'
        )
        target.write_text(unit, encoding='utf-8')
        subprocess.run(['systemctl', '--user', 'daemon-reload'], check=False)
        subprocess.run(['systemctl', '--user', 'enable', 'gpu-mcp.service'], check=False)
        print(f'Installed Linux systemd user unit: {target}')


def _cmd_uninstall_autostart(_args):
    target = _autostart_target()
    if sys.platform == 'darwin' and target.is_file():
        subprocess.run(['launchctl', 'unload', '-w', str(target)], check=False)
    elif os.name != 'nt' and sys.platform != 'darwin':
        subprocess.run(['systemctl', '--user', 'disable', '--now', 'gpu-mcp.service'], check=False)
    if target.is_file():
        target.unlink()
        print(f'Removed autostart entry: {target}')
    else:
        print(f'No autostart entry found at {target}')


def main():
    parser = argparse.ArgumentParser(description='GPU MCP v2 — Unified Local GPU MCP Server')
    parser.add_argument('--config', default=None, help='Path to config.json')
    parser.add_argument('--port', type=int, default=None, help='Remote MCP HTTP port (default 18780)')
    parser.add_argument('--admin-port', type=int, default=None, help='Local 127.0.0.1 Admin UI port (default 18781)')
    parser.add_argument('--no-open', action='store_true', help='Do not open Admin UI in browser on startup')
    sub = parser.add_subparsers(dest='command')

    p_imp = sub.add_parser('import-v1', help='Import engine paths & projects (read-only) from legacy LocalGpuBridge/config.json')
    p_imp.add_argument('--v1-config', default=None)

    p_peer = sub.add_parser('add-peer', help='Add or update an authorized peer (Win11 VM or Tailscale VPS)')
    p_peer.add_argument('--id', required=True)
    p_peer.add_argument('--name', default=None)
    p_peer.add_argument('--peer-ip', required=True)
    p_peer.add_argument('--listen-ip', required=True)
    p_peer.add_argument('--type', choices=('private_wg', 'tailscale'), default='private_wg')
    p_peer.add_argument('--modules', default=None, help='Comma-separated allowed modules')
    p_peer.add_argument('--allow-scripts', action='store_true', help='Allow kernel-sandboxed and engine script execution in approved directories')
    p_peer.add_argument('--token', default=None)

    sub.add_parser('install-autostart', help='Install OS login autostart entry (Windows Startup VBS / Linux systemd / macOS LaunchAgent)')
    sub.add_parser('uninstall-autostart', help='Remove OS login autostart entry')

    args = parser.parse_args()
    if args.command == 'import-v1':
        _cmd_import_v1(args)
    elif args.command == 'add-peer':
        _cmd_add_peer(args)
    elif args.command == 'install-autostart':
        _cmd_install_autostart(args)
    elif args.command == 'uninstall-autostart':
        _cmd_uninstall_autostart(args)
    else:
        _cmd_serve(args)


if __name__ == '__main__':
    main()
