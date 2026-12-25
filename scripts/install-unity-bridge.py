"""Configure dedicated Unity executable copies for GPU MCP v2 (no account data or host project registration)."""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import sys
import uuid

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
from gpu_mcp.config import ConfigStore, default_config_path


def configure(config_path, editor, cli):
    editor = pathlib.Path(editor).resolve()
    cli = pathlib.Path(cli).resolve()
    if editor.name.lower() != 'unity.exe' or not editor.is_file():
        raise ValueError('Select the installed Editor Unity.exe.')
    if not cli.is_file():
        raise ValueError('Select the official Unity CLI executable.')
    if not (editor.parent / 'Data').is_dir():
        raise ValueError('The Editor installation is incomplete.')

    def dedicated(source, name):
        target = source.with_name(name)
        if not target.exists() or hashlib.sha256(target.read_bytes()).digest() != hashlib.sha256(source.read_bytes()).digest():
            staged = target.with_name(target.name + '.' + uuid.uuid4().hex + '.tmp')
            shutil.copy2(source, staged)
            staged.replace(target)
        return str(target)

    store = ConfigStore(pathlib.Path(config_path))
    eng = store.update_engines({
        'unity_executable': dedicated(editor, 'Unity-LocalGpu.exe'),
        'unity_cli_executable': dedicated(cli, 'unity-cli-local-gpu.exe'),
    })
    return {
        'configured': True,
        'unity_executable': eng['unity_executable'],
        'unity_cli_executable': eng['unity_cli_executable'],
        'next': 'Run scripts/Setup-Privacy.ps1 as administrator (or click Setup Privacy in GPU MCP v2 Web UI).',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=pathlib.Path, default=default_config_path())
    parser.add_argument('--editor', type=pathlib.Path, required=True)
    parser.add_argument('--cli', type=pathlib.Path, required=True)
    args = parser.parse_args()
    print(json.dumps(configure(args.config, args.editor, args.cli)))


if __name__ == '__main__':
    main()
