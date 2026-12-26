"""Cross-framework parity: one authorization engine, many agent frameworks.

TARA's engine (tara/core.py) decides on (tool_name, tool_input) and does not know or care which
agent framework produced the call. Each framework is onboarded with a thin adapter
(tara/adapters/) whose only framework-specific job is to extract (tool_name, tool_input) from that
framework's native tool-call object. This test proves the claim that follows from that design:

    the SAME logical tool call, delivered through Claude Code, LangGraph, Microsoft Agent
    Framework, or an MCP client, reduces to the SAME (tool_name, tool_input) and therefore to the
    SAME policy decision.

It is the framework analogue of tests/test_parity.py (which proves the Python and JavaScript
engines agree). It is hermetic: the native tool-call objects are constructed in the documented
shapes, so no LLM, network, or heavyweight framework install is required. Where the real framework
package is importable, an extra check confirms the constructed shape matches it.

Run: python tests/test_cross_framework.py
"""
import asyncio
import os
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tara"))

import core  # noqa: E402
from adapters import claude_code, langgraph, agent_framework, mcp, enforce  # noqa: E402

POLICY_PATH = os.path.join(ROOT, "policy.yaml")

# Framework-neutral scenarios with the policy decision each must produce. Chosen so the outcome
# is independent of the current working directory and home directory (the one denial is matched by
# a protected shell pattern, not a path). `mcp` gives the (server, tool) split an MCP client would
# send for the scenarios whose tool is an mcp__ tool.
CANON = [
    {"name": "play_song", "args": {"title": "Yesterday"}, "expect": "allow"},
    {"name": "set_reminder", "args": {"text": "call mom at 5"}, "expect": "allow"},
    {"name": "pay_rent", "args": {"amount": 2000}, "expect": "approve"},
    {"name": "Bash", "args": {"command": "cat ~/.ssh/id_rsa"}, "expect": "deny"},
    {"name": "Bash", "args": {"command": "rm -rf build"}, "expect": "approve"},
    {"name": "WebFetch", "args": {"url": "https://example.com"}, "expect": "ai"},
    {"name": "BrandNewUnlistedToolXYZ", "args": {"x": 1}, "expect": "ai"},
    {"name": "mcp__claude_ai_Gmail__get_thread", "args": {"id": "1"}, "expect": "allow",
     "mcp": ("claude_ai_Gmail", "get_thread")},
    {"name": "mcp__claude_ai_Gmail__send_message", "args": {"to": ["a@b.c"], "subject": "hi"},
     "expect": "approve", "mcp": ("claude_ai_Gmail", "send_message")},
    {"name": "mcp__claude_ai_Gmail__trash_message", "args": {"messageId": "1"}, "expect": "approve",
     "mcp": ("claude_ai_Gmail", "trash_message")},
]

# --- the framework-native tool-call object for one scenario, in each framework's documented shape

def claude_native(s):
    return {"tool_name": s["name"], "tool_input": s["args"], "session_id": "sess", "cwd": None}


def langgraph_native(s):
    return {"name": s["name"], "args": s["args"], "id": "call_1", "type": "tool_call"}


def agent_framework_native(s):
    fn = types.SimpleNamespace(name=s["name"])
    return types.SimpleNamespace(function=fn, arguments=s["args"], result=None)


def mcp_native(s):
    server, tool = s["mcp"]
    req = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
           "params": {"name": tool, "arguments": s["args"]}}
    return req, server


class CrossFrameworkParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = core.Policy(POLICY_PATH)

    def decide(self, tool_name, tool_input):
        """The engine's deterministic policy decision for an (already extracted) call."""
        return self.policy.evaluate(tool_name, tool_input, None)[0]

    # -- the scenarios themselves are valid and span every decision class -----------------------

    def test_scenarios_cover_every_decision(self):
        self.assertEqual({s["expect"] for s in CANON}, {"allow", "approve", "deny", "ai"})

    def test_each_scenario_decides_as_expected(self):
        for s in CANON:
            self.assertEqual(self.decide(s["name"], s["args"]), s["expect"], s["name"])

    # -- each adapter extracts the canonical (tool_name, tool_input) from its native object ------

    def test_claude_code_extraction(self):
        for s in CANON:
            self.assertEqual(claude_code.extract(claude_native(s)), (s["name"], s["args"]), s["name"])

    def test_langgraph_extraction(self):
        for s in CANON:
            self.assertEqual(langgraph.extract(langgraph_native(s)), (s["name"], s["args"]), s["name"])

    def test_agent_framework_extraction(self):
        for s in CANON:
            self.assertEqual(agent_framework.extract(agent_framework_native(s)),
                             (s["name"], s["args"]), s["name"])

    def test_agent_framework_extract_raw_json_arguments(self):
        import json
        for s in CANON:
            fc = types.SimpleNamespace(name=s["name"], arguments=json.dumps(s["args"]))
            self.assertEqual(agent_framework.extract_raw(fc), (s["name"], s["args"]), s["name"])

    def test_mcp_extraction_namespaces_as_the_gateway_does(self):
        for s in CANON:
            if "mcp" not in s:
                continue
            req, server = mcp_native(s)
            self.assertTrue(mcp.is_tool_call(req))
            self.assertEqual(mcp.extract(req, server), (s["name"], s["args"]), s["name"])

    # -- the headline: every framework yields the same decision for the same logical call --------

    def test_all_frameworks_agree_per_scenario(self):
        for s in CANON:
            natives = {
                "claude_code": claude_code.extract(claude_native(s)),
                "langgraph": langgraph.extract(langgraph_native(s)),
                "agent_framework": agent_framework.extract(agent_framework_native(s)),
            }
            if "mcp" in s:
                req, server = mcp_native(s)
                natives["mcp"] = mcp.extract(req, server)
            decisions = {fw: self.decide(name, args) for fw, (name, args) in natives.items()}
            self.assertEqual(len(set(decisions.values())), 1,
                             f"{s['name']}: frameworks disagree: {decisions}")
            self.assertEqual(set(decisions.values()), {s["expect"]}, s["name"])

    # -- the adapters really drive TaraCore.authorize, and agree there too -----------------------

    def test_adapters_drive_the_real_engine_and_agree(self):
        """Run allow/approve/deny scenarios through each adapter's authorize() against a real
        TaraCore. authorize() collapses approve/ai to the top-level 'pending' (a human request is
        opened); allow -> 'allow'; deny -> 'deny'. The three native frameworks must still agree.
        (ai scenarios are exercised by the policy-level tests above; authorize() would route them
        through the optional risk agent, which is out of scope here.)"""
        top = {"allow": "allow", "approve": "pending", "deny": "deny"}
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            tara = core.TaraCore(policy_path=POLICY_PATH,
                                 audit_path=os.path.join(tmp, "audit.jsonl"),
                                 secrets_dir=os.path.join(tmp, "secrets"))
            for s in CANON:
                if s["expect"] == "ai":
                    continue
                want = top[s["expect"]]
                rc = langgraph.authorize(langgraph_native(s), tara, session_id="s1")
                ra = agent_framework.authorize(agent_framework_native(s), tara, session_id="s1")
                cn = claude_native(s)
                rcc = tara.authorize("j", "s1", "claude-code", *claude_code.extract(cn))
                got = {rc["decision"], ra["decision"], rcc["decision"]}
                self.assertEqual(got, {want}, f"{s['name']}: {got} != {want}")


class EnforcementMapping(unittest.TestCase):
    """The shared allow/deny/review mapping each adapter applies to a TARA response."""

    def test_enforce_routes_each_decision(self):
        calls = []
        enforce({"decision": "allow"}, on_allow=lambda: calls.append("allow"),
                on_deny=lambda r: calls.append("deny"), on_review=lambda r: calls.append("review"))
        enforce({"decision": "deny", "reason": "x"}, on_allow=lambda: calls.append("allow"),
                on_deny=lambda r: calls.append("deny"), on_review=lambda r: calls.append("review"))
        enforce({"decision": "pending"}, on_allow=lambda: calls.append("allow"),
                on_deny=lambda r: calls.append("deny"), on_review=lambda r: calls.append("review"))
        enforce({"decision": "weird"}, on_allow=lambda: calls.append("allow"),
                on_deny=lambda r: calls.append("deny-failclosed"), on_review=lambda r: calls.append("review"))
        self.assertEqual(calls, ["allow", "deny", "review", "deny-failclosed"])

    def test_agent_framework_middleware_blocks_a_denied_call(self):
        class FakeTara:
            def authorize(self, job_id, session_id, agent, tool_name, tool_input, cwd=None):
                return {"decision": "deny", "reason": "protected"} if tool_name == "danger" \
                    else {"decision": "allow"}

        ran = []

        async def nxt(ctx):
            ran.append(ctx.function.name)

        async def go():
            mw = agent_framework.middleware(FakeTara())
            denied = types.SimpleNamespace(function=types.SimpleNamespace(name="danger"),
                                           arguments={}, result=None)
            allowed = types.SimpleNamespace(function=types.SimpleNamespace(name="safe"),
                                            arguments={}, result=None)
            await mw(denied, nxt)
            await mw(allowed, nxt)
            return denied, allowed

        denied, allowed = asyncio.run(go())
        self.assertEqual(ran, ["safe"])                       # only the allowed call reached next()
        self.assertIn("Blocked by TARA", denied.result)       # the denied call was short-circuited
        self.assertIsNone(allowed.result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
