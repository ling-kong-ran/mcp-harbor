"""Unified, token-efficient Local GPU MCP Server (v2)."""

__version__ = '2.0.0'

ALL_MODULES = (
    'comfyui',
    'unreal',
    'godot',
    'blender',
    'unity',
    'vroid',
    'sandbox',
)

WORKSPACE_MODULES = frozenset({'unreal', 'godot', 'blender', 'unity', 'vroid', 'sandbox'})
