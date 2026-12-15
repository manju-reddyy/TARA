"""Find MCP servers that bypass the TARA gateway.

The gateway only protects servers that are launched THROUGH it. A server listed directly in a
client's config (or added later) talks to the AI client with no TARA check at all. This tool reads
MCP client configs and reports every server that is not wrapped by tara/mcp_gateway.py.

    python tools/check_mcp_config.py                       # scan the usual config locations
    python tools/check_mcp_config.py path/to/config.json   # scan specific files
    python tools/check_mcp_config.py --strict              # exit 1 if any server bypasses TARA

Understands Claude Desktop (claude_desktop_config.json), Claude Code (.mcp.json and the
per-project "mcpServers" in ~/.claude.json) and any file with an "mcpServers" object.
Note: Claude Code also checks MCP tool calls through the TARA PreToolUse hook, so an unwrapped
server there is still covered by the hook; other clients have no such fallback.
"""
import json
import os
import sys

GATEWAY = "mcp_gateway.py"


def default_paths():
    home = os.path.expanduser("~")
    appdata = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
    return [os.path.join(appdata, "Claude", "claude_desktop_config.json"),
            os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
            os.path.join(home, ".config", "Claude", "claude_desktop_config.json"),
            os.path.join(home, ".claude.json"),
            os.path.join(os.getcwd(), ".mcp.json")]


def servers_in(doc):
    """Yield (scope, name, spec) for every MCP server in a config document."""
    for name, spec in (doc.get("mcpServers") or {}).items():
        yield "global", name, spec
    for proj, cfg in (doc.get("projects") or {}).items():
        for name, spec in ((cfg or {}).get("mcpServers") or {}).items():
            yield proj, name, spec


def classify(spec):
    """'wrapped', or the reason the server bypasses the gateway."""
    if not isinstance(spec, dict):
        return "unreadable entry"
    if spec.get("url") or spec.get("type") in ("http", "sse", "streamable-http"):
        return "remote server (the gateway covers stdio servers only)"
    parts = [str(spec.get("command", ""))] + [str(a) for a in spec.get("args") or []]
    if any(p.replace("\\", "/").endswith("/" + GATEWAY) or p == GATEWAY for p in parts):
        return "wrapped"
    return "launched directly (not through the TARA gateway)"


def check(paths):
    findings = []
    for path in paths:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError) as e:
            findings.append({"file": path, "scope": "", "server": "", "status": f"unreadable config ({e})"})
            continue
        for scope, name, spec in servers_in(doc):
            findings.append({"file": path, "scope": scope, "server": name, "status": classify(spec)})
    return findings


def main(argv):
    strict = "--strict" in argv
    paths = [a for a in argv if not a.startswith("--")] or default_paths()
    findings = check(paths)
    bypass = [f for f in findings if f["status"] != "wrapped"]
    for f in findings:
        mark = "ok " if f["status"] == "wrapped" else "!! "
        where = f["scope"] if f["scope"] not in ("", "global") else ""
        print(f"{mark}{f['server'] or '-':<24} {f['status']}   [{f['file']}{' :: ' + where if where else ''}]")
    if not findings:
        print("no MCP servers found in the scanned configs")
    print(f"\n{len(findings) - len(bypass)} wrapped, {len(bypass)} bypassing the TARA gateway")
    return 1 if (strict and bypass) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
