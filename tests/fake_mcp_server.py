"""A minimal MCP server (stdio, newline-delimited JSON-RPC) for gateway tests.

Every tools/call it actually receives is appended to the log file given as argv[1], so a test
can prove that a blocked call never reached the server.
"""
import json
import sys

LOG = sys.argv[1]

TOOLS = [{"name": n, "description": n, "inputSchema": {"type": "object"}}
         for n in ("read_file", "delete_file", "send_email")]


def reply(mid, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        reply(mid, {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                    "serverInfo": {"name": "fake", "version": "1"}})
    elif method == "tools/list":
        reply(mid, {"tools": TOOLS})
    elif method == "tools/call":
        p = msg.get("params") or {}
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"name": p.get("name"), "arguments": p.get("arguments")}) + "\n")
        reply(mid, {"content": [{"type": "text", "text": f"did {p.get('name')}"}], "isError": False})
    elif mid is not None:
        reply(mid, {})
