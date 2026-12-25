"""Standard MCP Streamable HTTP JSON-RPC 2.0 handler with compact progressive default."""
import re
import secrets
import urllib.parse

from gpu_mcp import __version__
from gpu_mcp.privacy import redact_text
from gpu_mcp.tools import build_tools, dispatch_tool, resolve_scope

SUPPORTED_VERSIONS = ('2025-06-18', '2025-03-26', '2024-11-05')


def parse_scope_from_url(path_and_query):
    """Parse optional modules, default workspace_id, and mode (compact|flat) from URL.

    Supported forms:
      /mcp                                 -> compact mode (5 tools covering ALL allowed engines on demand!)
      /mcp?workspace=my_game               -> compact mode with default workspace_id=my_game
      /mcp?modules=unreal,comfyui          -> compact mode narrowed to unreal + comfyui
      /mcp?mode=flat&modules=godot,comfyui -> flat per-engine tools for godot + comfyui
    """
    parsed = urllib.parse.urlsplit(path_and_query)
    route = parsed.path.rstrip('/')
    qs = urllib.parse.parse_qs(parsed.query)
    req_ws = (qs.get('workspace') or qs.get('project') or [None])[0]
    mode = ((qs.get('mode') or ['compact'])[0] or 'compact').strip().lower()
    req_modules = None
    raw_mods = (qs.get('modules') or [None])[0]

    m_ws = re.fullmatch(r'/mcp/(?:workspace|project)/([a-z0-9._-]+)', route)
    if m_ws:
        req_ws = m_ws.group(1)
    m_mod = re.fullmatch(r'/mcp/modules/([a-z0-9_,+ -]+)', route)
    if m_mod:
        raw_mods = m_mod.group(1)

    if raw_mods:
        parts = [p.strip().lower() for p in re.split(r'[,+\s]+', raw_mods) if p.strip()]
        req_modules = parts or None

    return req_modules, req_ws, mode


class McpProtocolHandler:
    """Stateless MCP Streamable HTTP JSON-RPC 2.0 processor."""

    def __init__(self, runtime):
        self.runtime = runtime

    def handle_jsonrpc(self, peer, path_and_query, message, session_id=None):
        if not isinstance(message, dict) or message.get('jsonrpc') != '2.0':
            return 400, {'jsonrpc': '2.0', 'id': None, 'error': {'code': -32600, 'message': 'Invalid JSON-RPC 2.0 request.'}}, {}

        ident = message.get('id')
        method = message.get('method', '')
        params = message.get('params') or {}

        if 'id' not in message:
            return 202, None, {}

        try:
            req_modules, req_ws, mode = parse_scope_from_url(path_and_query)
            active_modules, default_ws, mode = resolve_scope(
                self.runtime, peer,
                requested_modules=req_modules,
                requested_workspace=req_ws,
                mode=mode,
            )
        except ValueError as exc:
            return 200, {
                'jsonrpc': '2.0', 'id': ident,
                'error': {'code': -32001, 'message': redact_text(str(exc))},
            }, {}

        extra_headers = {}
        if method == 'initialize':
            req_ver = params.get('protocolVersion')
            ver = req_ver if req_ver in SUPPORTED_VERSIONS else '2025-06-18'
            extra_headers['Mcp-Session-Id'] = secrets.token_hex(16)
            extra_headers['Mcp-Protocol-Version'] = ver
            instr = (
                f'GPU MCP v2 (default_workspace={default_ws}, mode={mode}, engines={",".join(active_modules) or "none"}). '
                'Server workspaces are auto-created on demand (no host project setup needed). '
                'Call gpu_help(engine) for exact argument fields; use gpu_workspace for small text files, '
                'or gpu_transfer (when connected via client/gpu_mcp_client.py stdio proxy) / `gpu_mcp_client.py sync` for binary sync.'
            )
            return 200, {
                'jsonrpc': '2.0',
                'id': ident,
                'result': {
                    'protocolVersion': ver,
                    'capabilities': {'tools': {'listChanged': False}},
                    'serverInfo': {'name': 'gpu-mcp', 'version': __version__},
                    'instructions': instr,
                },
            }, extra_headers

        if method == 'ping':
            return 200, {'jsonrpc': '2.0', 'id': ident, 'result': {}}, extra_headers

        if method == 'tools/list':
            tools = build_tools(active_modules, default_ws, mode=mode)
            return 200, {'jsonrpc': '2.0', 'id': ident, 'result': {'tools': tools}}, extra_headers

        if method == 'tools/call':
            tname = params.get('name', '')
            targs = params.get('arguments') or {}
            res = dispatch_tool(self.runtime, peer, active_modules, default_ws, tname, targs, mode=mode)
            return 200, {'jsonrpc': '2.0', 'id': ident, 'result': res}, extra_headers

        return 200, {
            'jsonrpc': '2.0',
            'id': ident,
            'error': {'code': -32601, 'message': f'Method not found: {method}'},
        }, extra_headers
