"""Minimal, strict JSON-RPC 2.0 stdio MCP server helper for MCP Harbor built-in servers."""
import json
import sys


def schema(properties=None, required=None):
    return {
        'type': 'object',
        'properties': properties or {},
        'required': list(required or []),
        'additionalProperties': False,
    }


def tool_def(name, properties=None, required=None, readonly=True, destructive=False):
    return {
        'name': name,
        'inputSchema': schema(properties, required),
        'annotations': {
            'readOnlyHint': bool(readonly),
            'destructiveHint': bool(destructive),
            'openWorldHint': False,
        },
    }


def ok_result(data):
    if isinstance(data, dict):
        text = json.dumps(data, ensure_ascii=False, separators=(',', ':'))
        return {
            'structuredContent': data,
            'content': [{'type': 'text', 'text': text}],
            'isError': False,
        }
    return {
        'content': [{'type': 'text', 'text': str(data)}],
        'isError': False,
    }


def err_result(message):
    return {
        'content': [{'type': 'text', 'text': str(message)[:500]}],
        'isError': True,
    }


def serve(name, version, tools, dispatch):
    """Run a standard stdio MCP loop on stdin/stdout."""
    out = sys.stdout.buffer
    for raw in sys.stdin.buffer:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        ident = msg.get('id')
        method = msg.get('method', '')
        params = msg.get('params') or {}
        if ident is None:
            continue
        try:
            if method == 'initialize':
                reply = {
                    'protocolVersion': params.get('protocolVersion') or '2025-06-18',
                    'capabilities': {'tools': {}},
                    'serverInfo': {'name': name, 'version': version},
                }
            elif method == 'ping':
                reply = {}
            elif method == 'tools/list':
                reply = {'tools': list(tools)}
            elif method == 'tools/call':
                tname = params.get('name', '')
                args = params.get('arguments') or {}
                if not isinstance(args, dict):
                    reply = err_result('arguments must be an object')
                else:
                    try:
                        reply = ok_result(dispatch(tname, args))
                    except Exception as exc:
                        reply = err_result(exc)
            else:
                out.write((json.dumps({'jsonrpc': '2.0', 'id': ident,
                                       'error': {'code': -32601, 'message': 'Method not found'}},
                                      ensure_ascii=False) + '\n').encode('utf-8'))
                out.flush()
                continue
            out.write((json.dumps({'jsonrpc': '2.0', 'id': ident, 'result': reply},
                                  ensure_ascii=False, separators=(',', ':')) + '\n').encode('utf-8'))
            out.flush()
        except Exception as exc:
            out.write((json.dumps({'jsonrpc': '2.0', 'id': ident,
                                   'error': {'code': -32000, 'message': str(exc)[:300]}},
                                  ensure_ascii=False) + '\n').encode('utf-8'))
            out.flush()
