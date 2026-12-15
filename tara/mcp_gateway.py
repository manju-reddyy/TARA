"""TARA MCP authorization gateway.

Sits between an MCP client (any AI application) and an MCP server, on the stdio transport
(newline-delimited JSON-RPC). Every `tools/call` is authorized by TARA before it reaches the
server; everything else (initialize, tools/list, notifications, ...) passes through unchanged.

    client  <-->  mcp_gateway.py --name files -- python my_server.py  <-->  MCP server
                         |
                         +--> TARA /authorize, /wait, /consume, /observe

The tool is presented to TARA as  mcp__<name>__<tool>,  the same naming the policy already
uses, so existing rules apply. A denied call never reaches the server: the client gets an MCP
tool result with isError=true and TARA's reason. Fails closed: if TARA cannot be reached or
anything goes wrong, the call is blocked.

Usage in an MCP client config:
    "command": "python", "args": ["~/tara/tara/mcp_gateway.py", "--name", "files", "--",
                                  "npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"]
"""
import argparse
import copy
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.request

TARA_URL = os.environ.get("TARA_URL", "http://127.0.0.1:8765")
MAX_WAIT = 140          # a little longer than TARA's approval window, so TARA decides expiry


class HttpTara:
    """Talks to the TARA server, like the Claude Code hook does."""

    def __init__(self, url=TARA_URL):
        self.url = url

    def _call(self, route, payload, timeout=40):
        req = urllib.request.Request(self.url + route, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())

    def authorize(self, job_id, session_id, agent, tool_name, tool_input):
        return self._call("/authorize", {"job_id": job_id, "session_id": session_id, "agent": agent,
                                         "tool_name": tool_name, "tool_input": tool_input}, timeout=90)

    def wait(self, request_id, timeout=25):
        return self._call("/wait", {"request_id": request_id, "timeout": timeout})

    def consume(self, grant, session_id, tool_name, tool_input):
        return self._call("/consume", {"grant": grant, "session_id": session_id, "tool_name": tool_name,
                                       "tool_input": tool_input})

    def observe(self, session_id, job_id, tool_name, tool_input, response):
        self._call("/observe", {"session_id": session_id, "job_id": job_id, "tool_name": tool_name,
                                "tool_input": tool_input, "tool_response": response[:200000]}, timeout=20)


class CoreTara:
    """In-process adapter around a TaraCore (used by tests and embedded deployments)."""

    def __init__(self, core):
        self.core = core

    def authorize(self, job_id, session_id, agent, tool_name, tool_input):
        return self.core.authorize(job_id, session_id, agent, tool_name, tool_input)

    def wait(self, request_id, timeout=25):
        return self.core.wait(request_id, timeout)

    def consume(self, grant, session_id, tool_name, tool_input):
        return self.core.consume(grant, session_id, tool_name, tool_input)

    def observe(self, session_id, job_id, tool_name, tool_input, response):
        self.core.observe(session_id, job_id, tool_name, tool_input, response)


class Gateway:
    def __init__(self, server_name, upstream_cmd, tara, client_write, job_id="mcp", session_id=None,
                 max_wait=MAX_WAIT):
        self.name = server_name
        self.tara = tara
        self.client_write = client_write            # callable(str line) -> None
        self.job_id = job_id
        self.session_id = session_id or "mcp-" + secrets.token_hex(6)
        self.agent = f"mcp:{server_name}"
        self.max_wait = max_wait
        self._calls = {}                            # JSON-RPC id -> (tool_name, tool_input) awaiting a result
        self._lock = threading.Lock()
        self._upstream_lock = threading.Lock()
        self.proc = subprocess.Popen(upstream_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, encoding="utf-8", bufsize=1)
        self._reader = threading.Thread(target=self._read_upstream, daemon=True)
        self._reader.start()

    # --- client -> server -------------------------------------------------------------------

    def handle_client(self, line):
        line = line.strip()
        if not line:
            return
        try:
            msg = json.loads(line)
        except ValueError:
            return                                  # not JSON-RPC; never forward unparsed input
        if isinstance(msg, dict) and msg.get("method") == "tools/call" and "id" in msg:
            threading.Thread(target=self._gate, args=(msg,), daemon=True).start()
        else:
            self._to_upstream(msg)

    def _gate(self, msg):
        params = msg.get("params") or {}
        tool = str(params.get("name", ""))
        args = copy.deepcopy(params.get("arguments") or {})     # authorize and forward the same bytes
        tara_name = f"mcp__{self.name}__{tool}"
        try:
            verdict = self._authorize(tara_name, args)
        except Exception as e:                      # fail closed
            verdict = (False, f"TARA unreachable or failed ({type(e).__name__}); failing closed")
        ok, reason = verdict
        if not ok:
            return self._reply_error(msg["id"], reason)
        forward = {**msg, "params": {**params, "arguments": args}}
        with self._lock:
            self._calls[msg["id"]] = (tara_name, args)
        self._to_upstream(forward)

    def _authorize(self, tara_name, args):
        r = self.tara.authorize(self.job_id, self.session_id, self.agent, tara_name, args)
        if r["decision"] == "allow":
            return True, r.get("reason", "")
        if r["decision"] != "pending":
            return False, r.get("reason", "denied by TARA")
        deadline = time.time() + self.max_wait
        while time.time() < deadline:
            w = self.tara.wait(r["request_id"], timeout=min(25, max(0.1, deadline - time.time())))
            if w["status"] == "pending":
                continue
            if w["status"] != "approved":
                return False, f"TARA: human approval {w['status']}"
            c = self.tara.consume(w["grant"], self.session_id, tara_name, args)
            if c.get("ok"):
                return True, "TARA: approved by the human"
            return False, "TARA: grant rejected: " + c.get("reason", "unknown")
        return False, "TARA: approval timed out"

    def _reply_error(self, rid, reason):
        self.client_write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {
            "content": [{"type": "text", "text": f"Blocked by TARA: {reason}. Do not retry another way; "
                                                 "tell the user it is blocked."}],
            "isError": True}}))

    def _to_upstream(self, msg):
        with self._upstream_lock:
            self.proc.stdin.write(json.dumps(msg) + "\n")
            self.proc.stdin.flush()

    # --- server -> client -------------------------------------------------------------------

    def _read_upstream(self):
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            call = None
            if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
                with self._lock:
                    call = self._calls.pop(msg["id"], None)
            if call:                                # signed execution receipt of what actually ran
                try:
                    self.tara.observe(self.session_id, self.job_id, call[0], call[1],
                                      json.dumps(msg.get("result", msg.get("error"))))
                except Exception:
                    pass
            self.client_write(json.dumps(msg))

    def close(self):
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def main():
    ap = argparse.ArgumentParser(description="TARA authorization gateway for an MCP server (stdio)")
    ap.add_argument("--name", required=True, help="server name; tools appear to TARA as mcp__<name>__<tool>")
    ap.add_argument("--job", default=os.environ.get("TARA_JOB_ID", "mcp"))
    ap.add_argument("upstream", nargs=argparse.REMAINDER, help="-- command that starts the MCP server")
    a = ap.parse_args()
    cmd = a.upstream[1:] if a.upstream[:1] == ["--"] else a.upstream
    if not cmd:
        ap.error("give the upstream MCP server command after --")
    out_lock = threading.Lock()

    def write(line):
        with out_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    gw = Gateway(a.name, cmd, HttpTara(), write, job_id=a.job)
    for line in sys.stdin:
        gw.handle_client(line)
    gw.close()


if __name__ == "__main__":
    main()
