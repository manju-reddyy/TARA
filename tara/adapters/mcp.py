"""MCP (Model Context Protocol) adapter — the universal route.

Any MCP-speaking framework (Claude Code, a LangGraph agent via ``langchain-mcp-adapters``,
Microsoft Agent Framework via its MCP tools, and others) reaches a tool with the same JSON-RPC
request::

    {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
     "params": {"name": "read_file", "arguments": {"path": "/etc/passwd"}}}

``tara/mcp_gateway.py`` gates exactly this message for a whole MCP server. The gateway presents
the tool to TARA as ``mcp__<server_name>__<tool>`` so the existing policy rules for ``mcp__*``
apply; this module reproduces that extraction so the parity test can check the MCP shape too.
"""


def extract(request, server_name):
    """A JSON-RPC ``tools/call`` request + the gateway's server name -> ``(tool_name, tool_input)``.
    The tool is namespaced ``mcp__<server_name>__<tool>``, matching ``tara/mcp_gateway.py``."""
    params = request.get("params") or {}
    tool = str(params.get("name", ""))
    args = params.get("arguments") or {}
    return f"mcp__{server_name}__{tool}", args


def is_tool_call(message):
    """True for a JSON-RPC ``tools/call`` request (what the gateway authorizes; everything else
    passes through)."""
    return isinstance(message, dict) and message.get("method") == "tools/call" and "id" in message
