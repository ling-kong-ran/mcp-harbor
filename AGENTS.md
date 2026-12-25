# Developer Notes (`orca-tools` v2)

- Core server (`gpu_mcp/`) and cross-platform client (`client/gpu_mcp_client.py`) use **Python 3.10+ standard library only** (zero third-party runtime dependencies).
- Keep the remote boundary strictly private:
  - Never bind remote MCP listeners to `0.0.0.0` or public IPs.
  - All remote JSON responses pass through `gpu_mcp.privacy.redact_json` and PNG artifacts through `strip_png_metadata`.
  - Never expose host paths, hostnames, usernames, GPU/CPU models, or `+08:00` timestamps.
- Keep tool schemas lean and strictly sorted alphabetically in `gpu_mcp/tools.py` for LLM Prompt Cache stability.
- Run the full verification suite after every change:
  ```sh
  python -m unittest discover -s tests -v
  ```
