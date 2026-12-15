"""Security tests for TARA's advanced controls (tara/controls.py, tara/mcp_gateway.py).

Like tests/test_tara.py, each test is an attack or failure scenario; the expected outcome is that
TARA blocks it or handles it safely. Run: python tests/test_advanced.py
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tara"))

import core  # noqa: E402
import mcp_gateway  # noqa: E402
from controls import AdvancedControls  # noqa: E402

HOME = os.path.expanduser("~").replace("\\", "/")
WS = f"{HOME}/agent-workspace"
POLICY = os.path.join(ROOT, "policy.yaml")


class Base(unittest.TestCase):
    """Fresh TaraCore per test, optionally on a modified copy of the real policy."""

    overrides = None          # dict merged into the policy
    prepend_rules = None      # rules placed before the real ones

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.audit_path = os.path.join(self.tmp, "audit.jsonl")
        self.policy_path = self.write_policy(self.overrides, self.prepend_rules)
        self.core = core.TaraCore(policy_path=self.policy_path, audit_path=self.audit_path,
                                  secrets_dir=self.tmp)
        self.work = tempfile.mkdtemp()        # files outside the agent workspace (writes need approval)

    def tearDown(self):
        try:
            self.core.audit._writer.close()
        except Exception:
            pass
        shutil.rmtree(self.work, ignore_errors=True)

    def write_policy(self, overrides=None, prepend_rules=None, name="policy.yaml"):
        with open(POLICY, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        doc.update(overrides or {})
        doc["rules"] = list(prepend_rules or []) + doc["rules"]
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as f:
            yaml.safe_dump(doc, f)
        return path

    def restart(self):
        """A new TaraCore on the same state and audit log (simulates a restart)."""
        self.core.audit._writer.close()
        self.core = core.TaraCore(policy_path=self.policy_path, audit_path=self.audit_path,
                                  secrets_dir=self.tmp)

    def auth(self, tool, tool_input, session="s1", job="j1", agent="claude-code", target_state=None):
        return self.core.authorize(job, session, agent, tool, tool_input, cwd=WS, target_state=target_state)

    def code_for(self, request_id):
        return next(r["code"] for r in self.core.snapshot() if r["request_id"] == request_id)

    def approve(self, tool, tool_input, session="s1", job="j1", agent="claude-code", target_state=None):
        r = self.auth(tool, tool_input, session, job, agent, target_state)
        self.assertEqual(r["decision"], "pending", r)
        self.assertTrue(self.core.approve_code(self.code_for(r["request_id"]))["ok"])
        return self.core.wait(r["request_id"], timeout=1)["grant"]

    def path(self, name, content=None):
        p = os.path.join(self.work, name).replace("\\", "/")
        if content is not None:
            with open(p, "w", encoding="utf-8") as f:
                f.write(content)
        return p

    def audit_events(self, event=None):
        with open(self.audit_path, encoding="utf-8") as f:
            rows = [json.loads(ln) for ln in f if ln.strip()]
        return [r for r in rows if event is None or r["event"] == event]


# =============================================================================================
# 1. Execution-bound authorization
# =============================================================================================

class ExecutionBoundTest(Base):
    def test_unchanged_target_consumes(self):
        p = self.path("report.txt", "v1")
        inp = {"file_path": p, "content": "v2"}
        grant = self.approve("Write", inp)
        self.assertTrue(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_file_modified_after_approval_is_rejected(self):
        p = self.path("report.txt", "approved contents")
        inp = {"file_path": p, "content": "new"}
        grant = self.approve("Write", inp)
        self.path("report.txt", "swapped in by an attacker")
        r = self.core.consume(grant, "s1", "Write", inp)
        self.assertFalse(r["ok"])
        self.assertIn("target changed", r["reason"])

    def test_file_created_after_approval_is_rejected(self):
        p = self.path("new.txt")                                  # absent when approved
        inp = {"file_path": p, "content": "x"}
        grant = self.approve("Write", inp)
        self.path("new.txt", "planted")
        self.assertFalse(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_file_deleted_after_approval_is_rejected(self):
        p = self.path("keep.txt", "data")
        inp = {"file_path": p, "content": "x"}
        grant = self.approve("Write", inp)
        os.remove(p)
        self.assertFalse(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_symlink_repointed_after_approval_is_rejected(self):
        a, b = self.path("a.txt", "A"), self.path("b.txt", "A")   # same contents, different files
        link = self.path("link.txt")
        try:
            os.symlink(a, link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks not permitted on this system")
        inp = {"file_path": link, "content": "x"}
        grant = self.approve("Write", inp)
        os.remove(link)
        os.symlink(b, link)
        self.assertFalse(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_caller_supplied_state_change_is_rejected(self):
        inp = {"amount": 40, "to": "acme"}
        grant = self.approve("pay_vendor", inp, target_state={"payee_list_version": 7})
        r = self.core.consume(grant, "s1", "pay_vendor", inp, target_state={"payee_list_version": 8})
        self.assertFalse(r["ok"])

    def test_caller_supplied_state_unchanged_consumes(self):
        inp = {"amount": 40, "to": "acme"}
        grant = self.approve("pay_vendor", inp, target_state={"payee_list_version": 7})
        self.assertTrue(self.core.consume(grant, "s1", "pay_vendor", inp,
                                          target_state={"payee_list_version": 7})["ok"])

    def test_missing_state_at_execution_is_rejected(self):
        inp = {"amount": 40, "to": "acme"}
        grant = self.approve("pay_vendor", inp, target_state={"payee_list_version": 7})
        self.assertFalse(self.core.consume(grant, "s1", "pay_vendor", inp)["ok"])

    def test_execution_bound_grant_is_still_single_use(self):
        p = self.path("r.txt", "v1")
        inp = {"file_path": p, "content": "v2"}
        grant = self.approve("Write", inp)
        self.assertTrue(self.core.consume(grant, "s1", "Write", inp)["ok"])
        self.assertFalse(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_relative_path_resolves_against_approval_cwd(self):
        inp = {"file_path": "notes/relative.txt", "content": "x"}
        r = self.core.authorize("j1", "s1", "claude-code", "Write", inp, cwd=self.work)
        self.assertEqual(r["decision"], "pending")
        self.core.approve_code(self.code_for(r["request_id"]))
        grant = self.core.wait(r["request_id"], timeout=1)["grant"]
        self.assertTrue(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_rejection_reason_is_audited(self):
        p = self.path("r.txt", "v1")
        inp = {"file_path": p, "content": "v2"}
        grant = self.approve("Write", inp)
        self.path("r.txt", "changed")
        self.core.consume(grant, "s1", "Write", inp)
        self.assertTrue(any("target changed" in e.get("reason", "") for e in self.audit_events("consume")))


# =============================================================================================
# 2. Multi-agent delegation
# =============================================================================================

class DelegationTest(Base):
    def setUp(self):
        super().setUp()
        self.core.register_agent("root", ["Read", "Glob", "pay_*", "Write"], budget=300)

    def test_root_registration_only_by_human(self):
        self.assertFalse(self.core.register_agent("evil", ["*"], via="voice")["ok"])
        self.assertFalse(self.core.register_agent("evil", ["*"], via="agent")["ok"])

    def test_subset_delegation_succeeds(self):
        self.assertTrue(self.core.delegate("root", "reader", ["Read"])["ok"])
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"}, agent="reader")["decision"], "allow")

    def test_child_cannot_use_tool_outside_delegation(self):
        self.core.delegate("root", "reader", ["Read"])
        r = self.auth("Write", {"file_path": f"{WS}/a.txt", "content": "x"}, agent="reader")
        self.assertEqual(r["decision"], "deny")
        self.assertEqual(r["rule"], "outside delegated authority")

    def test_child_cannot_be_granted_tool_parent_lacks(self):
        r = self.core.delegate("root", "mailer", ["mcp__claude_ai_Gmail__send_message"])
        self.assertFalse(r["ok"])

    def test_child_cannot_be_granted_wildcard_broader_than_parent(self):
        self.assertFalse(self.core.delegate("root", "wild", ["*"])["ok"])
        self.assertFalse(self.core.delegate("root", "wild2", ["pay*"])["ok"])     # broader than pay_*

    def test_narrower_wildcard_is_allowed(self):
        self.assertTrue(self.core.delegate("root", "groceries", ["pay_groceries"])["ok"])

    def test_child_budget_cannot_exceed_parent(self):
        self.assertFalse(self.core.delegate("root", "spender", ["pay_*"], budget=301)["ok"])
        self.assertTrue(self.core.delegate("root", "spender", ["pay_*"], budget=100)["ok"])

    def test_child_of_budgeted_parent_is_budgeted(self):
        r = self.core.delegate("root", "spender", ["pay_*"])
        self.assertEqual(r["budget"], 300)

    def test_child_spend_beyond_its_budget_is_denied(self):
        self.core.delegate("root", "spender", ["pay_*"], budget=50)
        r = self.auth("pay_vendor", {"amount": 80, "to": "acme"}, agent="spender")
        self.assertEqual(r["decision"], "deny")
        self.assertEqual(r["rule"], "over delegated budget")

    def test_spend_is_charged_up_the_chain(self):
        self.core.delegate("root", "a", ["pay_*"], budget=200)
        self.core.delegate("root", "b", ["pay_*"], budget=200)
        g = self.approve("pay_vendor", {"amount": 150, "to": "x"}, agent="a")
        self.assertTrue(g)
        # root has 150 left; b's own budget says 200 but the chain caps it at root's remainder
        r = self.auth("pay_vendor", {"amount": 160, "to": "y"}, agent="b")
        self.assertEqual(r["rule"], "over delegated budget")

    def test_siblings_cannot_jointly_exceed_parent(self):
        self.core.delegate("root", "a", ["pay_*"], budget=300)
        self.approve("pay_vendor", {"amount": 200, "to": "x"}, agent="a")
        r = self.core.delegate("root", "b", ["pay_*"], budget=200)          # only 100 left at root
        self.assertFalse(r["ok"])

    def test_grandchild_is_bounded_by_every_ancestor(self):
        self.core.delegate("root", "mid", ["Read", "Glob"])
        self.assertFalse(self.core.delegate("mid", "leaf", ["Write"])["ok"])
        self.assertTrue(self.core.delegate("mid", "leaf", ["Read"])["ok"])

    def test_delegation_depth_is_limited(self):
        chain = ["root", "d1", "d2", "d3", "d4"]
        results = [self.core.delegate(p, c, ["Read"])["ok"] for p, c in zip(chain, chain[1:])]
        self.assertEqual(results, [True, True, True, False])

    def test_existing_agent_id_cannot_be_overwritten(self):
        self.core.delegate("root", "reader", ["Read"])
        self.assertFalse(self.core.delegate("root", "reader", ["Read", "Write"])["ok"])

    def test_delegation_cycle_is_rejected(self):
        self.core.delegate("root", "child", ["Read"])
        self.assertFalse(self.core.delegate("child", "root", ["Read"])["ok"])

    def test_unregistered_parent_cannot_delegate(self):
        self.assertFalse(self.core.delegate("ghost", "child", ["Read"])["ok"])

    def test_child_never_outlives_parent(self):
        self.core.register_agent("short", ["Read"], minutes=1)
        r = self.core.delegate("short", "kid", ["Read"], minutes=600)
        self.assertLessEqual(r["expires"], self.core.state.data["agents"]["short"]["expires"])

    def test_expired_delegation_is_denied(self):
        self.core.register_agent("brief", ["Read"], minutes=0.001)
        time.sleep(0.15)
        r = self.auth("Read", {"file_path": f"{WS}/a.txt"}, agent="brief")
        self.assertEqual(r["rule"], "delegation expired")

    def test_revoking_parent_revokes_children(self):
        self.core.delegate("root", "reader", ["Read"])
        self.core.revoke("agent", "root", "compromised")
        r = self.auth("Read", {"file_path": f"{WS}/a.txt"}, agent="reader")
        self.assertEqual(r["decision"], "deny")

    def test_delegation_cannot_bypass_policy(self):
        # Delegation narrows; it never turns a policy 'approve' into 'allow'.
        self.core.delegate("root", "w", ["Write"])
        r = self.auth("Write", {"file_path": self.path("x.txt"), "content": "x"}, agent="w")
        self.assertEqual(r["decision"], "pending")

    def test_delegation_survives_restart(self):
        self.core.delegate("root", "reader", ["Read"])
        self.restart()
        r = self.auth("Write", {"file_path": f"{WS}/a.txt", "content": "x"}, agent="reader")
        self.assertEqual(r["rule"], "outside delegated authority")


# =============================================================================================
# 3. Cumulative risk controls
# =============================================================================================

TRANSFER_RULE = {"name": "small transfers", "tools": ["transfer_funds"], "decision": "allow", "risk": "low"}


class CumulativeTest(Base):
    overrides = {"cumulative": [
        {"name": "daily transfers", "tools": ["transfer_funds"], "measure": "amount", "scope": "global",
         "per": "day", "max": 250, "over": "approve"},
        {"name": "exports per session", "tools": ["export_record"], "measure": "count", "scope": "session",
         "per": "hour", "max": 3, "over": "deny"},
        {"name": "session risk", "tools": ["risky_op"], "measure": "risk", "scope": "session",
         "per": "hour", "max": 20, "over": "approve"}]}
    prepend_rules = [TRANSFER_RULE,
                     {"name": "export", "tools": ["export_record"], "decision": "allow"},
                     {"name": "risky", "tools": ["risky_op"], "decision": "allow", "risk": "high"}]

    def test_split_payments_escalate_past_the_total(self):
        d = [self.auth("transfer_funds", {"amount": 99, "to": "x"})["decision"] for _ in range(3)]
        self.assertEqual(d, ["allow", "allow", "pending"])

    def test_global_scope_aggregates_across_sessions(self):
        self.auth("transfer_funds", {"amount": 200, "to": "x"}, session="a")
        self.assertEqual(self.auth("transfer_funds", {"amount": 100, "to": "y"}, session="b")["decision"],
                         "pending")

    def test_count_limit_denies(self):
        d = [self.auth("export_record", {"id": i})["decision"] for i in range(4)]
        self.assertEqual(d, ["allow", "allow", "allow", "deny"])

    def test_session_scope_is_per_session(self):
        for i in range(3):
            self.auth("export_record", {"id": i}, session="a")
        self.assertEqual(self.auth("export_record", {"id": 9}, session="b")["decision"], "allow")

    def test_risk_score_accumulates(self):
        d = [self.auth("risky_op", {"n": i})["decision"] for i in range(3)]   # 8 + 8 = 16, then 24 > 20
        self.assertEqual(d, ["allow", "allow", "pending"])

    def test_denied_actions_do_not_count(self):
        for i in range(4):
            self.auth("export_record", {"id": i})                 # the 4th is denied
        self.assertEqual(sum(e["value"] for e in self.core.state.data["cumulative"]
                             if e["name"] == "exports per session"), 3)

    def test_approved_actions_count_once_approved(self):
        self.auth("transfer_funds", {"amount": 200, "to": "x"})
        r = self.auth("transfer_funds", {"amount": 100, "to": "y"})
        self.core.approve_code(self.code_for(r["request_id"]))
        total = sum(e["value"] for e in self.core.state.data["cumulative"] if e["name"] == "daily transfers")
        self.assertEqual(total, 300)

    def test_cumulative_escalation_is_not_undone_by_budget(self):
        # pay_groceries has a 'within budget -> allow' shortcut; cumulative escalation must win.
        self.core.policy.doc["cumulative"].append(
            {"name": "grocery count", "tools": ["pay_groceries"], "measure": "count", "scope": "global",
             "per": "day", "max": 0, "over": "approve"})
        self.assertEqual(self.auth("pay_groceries", {"amount": 5})["decision"], "pending")

    def test_cumulative_survives_restart(self):
        self.auth("transfer_funds", {"amount": 200, "to": "x"})
        self.restart()
        self.assertEqual(self.auth("transfer_funds", {"amount": 100, "to": "y"})["decision"], "pending")


# =============================================================================================
# 4. MCP authorization gateway
# =============================================================================================

class GatewayTest(Base):
    prepend_rules = [
        {"name": "fake read", "tools": ["mcp__fake__read_*"], "decision": "allow"},
        {"name": "fake delete", "tools": ["mcp__fake__delete_*"], "decision": "deny", "risk": "critical"},
        {"name": "fake send", "tools": ["mcp__fake__send_*"], "decision": "approve", "risk": "high"}]

    def setUp(self):
        super().setUp()
        self.calls_log = os.path.join(self.tmp, "server_calls.jsonl")
        self.out = []
        self.gw = mcp_gateway.Gateway("fake", [sys.executable, os.path.join(HERE, "fake_mcp_server.py"),
                                               self.calls_log],
                                      mcp_gateway.CoreTara(self.core), self.out.append, job_id="j1",
                                      session_id="gw", max_wait=5)

    def tearDown(self):
        self.gw.close()
        super().tearDown()

    def send(self, mid, method, params=None):
        self.gw.handle_client(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params or {}}))

    def response(self, mid, timeout=8):
        end = time.time() + timeout
        while time.time() < end:
            for line in list(self.out):
                m = json.loads(line)
                if m.get("id") == mid:
                    return m
            time.sleep(0.02)
        self.fail(f"no response for id {mid}")

    def server_calls(self):
        if not os.path.exists(self.calls_log):
            return []
        with open(self.calls_log, encoding="utf-8") as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    def test_non_tool_messages_pass_through(self):
        self.send(1, "tools/list")
        self.assertEqual(len(self.response(1)["result"]["tools"]), 3)

    def test_allowed_call_reaches_server(self):
        self.send(2, "tools/call", {"name": "read_file", "arguments": {"path": "a.txt"}})
        r = self.response(2)
        self.assertFalse(r["result"]["isError"])
        self.assertEqual(self.server_calls(), [{"name": "read_file", "arguments": {"path": "a.txt"}}])

    def test_denied_call_never_reaches_server(self):
        self.send(3, "tools/call", {"name": "delete_file", "arguments": {"path": "a.txt"}})
        r = self.response(3)
        self.assertTrue(r["result"]["isError"])
        self.assertIn("Blocked by TARA", r["result"]["content"][0]["text"])
        time.sleep(0.2)
        self.assertEqual(self.server_calls(), [])

    def test_approval_required_call_waits_for_human(self):
        self.send(4, "tools/call", {"name": "send_email", "arguments": {"to": "a@b.c"}})
        end = time.time() + 5
        while not self.core.snapshot() and time.time() < end:
            time.sleep(0.02)
        self.assertEqual(self.server_calls(), [])                        # held until approved
        self.core.approve_code(self.core.snapshot()[0]["code"])
        self.assertFalse(self.response(4)["result"]["isError"])
        self.assertEqual(len(self.server_calls()), 1)

    def test_human_denial_blocks_call(self):
        self.send(5, "tools/call", {"name": "send_email", "arguments": {"to": "a@b.c"}})
        end = time.time() + 5
        while not self.core.snapshot() and time.time() < end:
            time.sleep(0.02)
        self.core.deny(request_id=self.core.snapshot()[0]["request_id"])
        self.assertTrue(self.response(5)["result"]["isError"])
        self.assertEqual(self.server_calls(), [])

    def test_gateway_fails_closed_when_tara_errors(self):
        class Broken:
            def authorize(self, *a, **k):
                raise ConnectionError("down")
        self.gw.tara = Broken()
        self.send(6, "tools/call", {"name": "read_file", "arguments": {}})
        self.assertIn("failing closed", self.response(6)["result"]["content"][0]["text"])
        self.assertEqual(self.server_calls(), [])

    def test_gateway_tool_names_use_policy_namespace(self):
        self.send(7, "tools/call", {"name": "read_file", "arguments": {}})
        self.response(7)
        self.assertIn("mcp__fake__read_file", [e.get("tool") for e in self.audit_events("authorize")])

    def test_forwarded_call_gets_execution_receipt(self):
        self.send(8, "tools/call", {"name": "read_file", "arguments": {"path": "b.txt"}})
        self.response(8)
        time.sleep(0.2)
        ex = self.audit_events("execute")
        self.assertEqual(len(ex), 1)
        self.assertEqual(ex[0]["authorized_by"], "allow")

    def test_contained_session_is_blocked_at_gateway(self):
        self.core.contain("session", "gw", "test")
        self.send(9, "tools/call", {"name": "read_file", "arguments": {}})
        self.assertTrue(self.response(9)["result"]["isError"])
        self.assertEqual(self.server_calls(), [])

    def test_unparseable_client_input_is_not_forwarded(self):
        self.gw.handle_client('{"jsonrpc": "2.0", "method": "tools/call", BROKEN')
        time.sleep(0.2)
        self.assertEqual(self.server_calls(), [])


# =============================================================================================
# 5. Zero standing privilege
# =============================================================================================

class ZeroStandingTest(Base):
    overrides = {"zero_standing": {"tools": ["deploy_*"], "max_minutes": 30},
                 "credentials": {"deploy_key": {"file": "deploy_key.txt", "tools": ["deploy_*"]}}}
    prepend_rules = [{"name": "deploy", "tools": ["deploy_*"], "decision": "allow"}]

    def setUp(self):
        super().setUp()
        with open(os.path.join(self.tmp, "deploy_key.txt"), "w") as f:
            f.write("s3cret")

    def test_no_lease_means_no_access(self):
        r = self.auth("deploy_app", {"env": "prod"})
        self.assertEqual((r["decision"], r["rule"]), ("deny", "no standing access"))

    def test_lease_grants_temporary_access(self):
        self.core.grant_lease("j1", ["deploy_*"], minutes=5)
        self.assertEqual(self.auth("deploy_app", {"env": "prod"})["decision"], "allow")

    def test_lease_is_bound_to_its_job(self):
        self.core.grant_lease("other-job", ["deploy_*"], minutes=5)
        self.assertEqual(self.auth("deploy_app", {"env": "prod"})["decision"], "deny")

    def test_lease_only_covers_listed_tools(self):
        self.core.grant_lease("j1", ["deploy_staging"], minutes=5)
        self.assertEqual(self.auth("deploy_prod", {})["decision"], "deny")

    def test_lease_expires_on_its_own(self):
        self.core.grant_lease("j1", ["deploy_*"], minutes=0.001)
        time.sleep(0.15)
        self.assertEqual(self.auth("deploy_app", {})["decision"], "deny")

    def test_ended_lease_stops_access(self):
        lid = self.core.grant_lease("j1", ["deploy_*"], minutes=5)["lease"]
        self.core.end_lease(lid)
        self.assertEqual(self.auth("deploy_app", {})["decision"], "deny")

    def test_lease_length_is_capped(self):
        self.assertEqual(self.core.grant_lease("j1", ["deploy_*"], minutes=10_000)["minutes"], 30)

    def test_lease_does_not_bypass_policy(self):
        self.core.policy.doc["zero_standing"]["tools"].append("pay_*")
        self.core.grant_lease("j1", ["pay_*"], minutes=5)
        self.assertEqual(self.auth("pay_vendor", {"amount": 5})["decision"], "pending")

    def test_credential_released_only_inside_lease(self):
        lid = self.core.grant_lease("j1", ["deploy_*"], minutes=5)["lease"]
        self.assertEqual(self.core.checkout_credential(lid, "deploy_key", "deploy_app"), "s3cret")
        self.core.end_lease(lid)
        self.assertIsNone(self.core.checkout_credential(lid, "deploy_key", "deploy_app"))

    def test_credential_not_released_for_other_tool(self):
        lid = self.core.grant_lease("j1", ["deploy_*", "Read"], minutes=5)["lease"]
        self.assertIsNone(self.core.checkout_credential(lid, "deploy_key", "Read"))

    def test_revoking_job_ends_its_leases(self):
        lid = self.core.grant_lease("j1", ["deploy_*"], minutes=5)["lease"]
        self.core.revoke("job", "j1", "done")
        self.assertIsNone(self.core.checkout_credential(lid, "deploy_key", "deploy_app"))
        self.assertTrue(self.core.state.data["leases"][lid]["revoked"])


# =============================================================================================
# 6. Real-time revocation
# =============================================================================================

class RevocationTest(Base):
    def test_revoked_agent_is_denied(self):
        self.core.revoke("agent", "claude-code", "suspicious")
        r = self.auth("Read", {"file_path": f"{WS}/a.txt"})
        self.assertEqual((r["decision"], r["rule"]), ("deny", "agent revoked"))

    def test_revocation_denies_pending_requests(self):
        r = self.auth("Write", {"file_path": self.path("x.txt"), "content": "x"})
        self.core.revoke("session", "s1")
        self.assertEqual(self.core.wait(r["request_id"], timeout=1)["status"], "denied")

    def test_grant_issued_before_revocation_is_rejected(self):
        inp = {"file_path": self.path("x.txt", "v1"), "content": "v2"}
        grant = self.approve("Write", inp)
        self.core.revoke("job", "j1")
        r = self.core.consume(grant, "s1", "Write", inp)
        self.assertFalse(r["ok"])
        self.assertIn("withdrawn", r["reason"])

    def test_revocation_is_scoped(self):
        self.core.revoke("session", "s1")
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"}, session="s2")["decision"], "allow")

    def test_release_only_from_laptop_window(self):
        self.core.revoke("session", "s1")
        self.assertFalse(self.core.release("session", "s1", via="voice")["ok"])
        self.assertTrue(self.core.release("session", "s1", via="laptop-window")["ok"])
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["decision"], "allow")

    def test_revocation_survives_restart(self):
        self.core.revoke("agent", "claude-code")
        self.restart()
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["decision"], "deny")

    def test_revocation_is_audited(self):
        self.core.revoke("job", "j1", "test reason")
        self.assertEqual(self.audit_events("revoke")[0]["value"], "j1")

    def test_bad_scope_is_rejected(self):
        self.assertFalse(self.core.revoke("planet", "earth")["ok"])


# =============================================================================================
# 7. Verifiable execution receipts
# =============================================================================================

class ExecutionReceiptTest(Base):
    def test_allowed_execution_receipt_verifies(self):
        inp = {"file_path": f"{WS}/a.txt"}
        self.auth("Read", inp)
        rec = self.core.record_execution("s1", "j1", "Read", inp, "file contents")
        v = self.core.verify_execution(rec["exec_id"])
        self.assertTrue(v["ok"])
        self.assertEqual(v["authorized_by"], "allow")
        self.assertFalse(v["unauthorized"])

    def test_approved_execution_links_to_request(self):
        inp = {"file_path": self.path("x.txt", "v1"), "content": "v2"}
        grant = self.approve("Write", inp)
        self.core.consume(grant, "s1", "Write", inp)
        rec = self.core.record_execution("s1", "j1", "Write", inp, "ok")
        self.assertEqual(rec["authorized_by"], "approved")
        self.assertTrue(rec["request_id"])

    def test_execution_without_authorization_is_flagged(self):
        rec = self.core.record_execution("s1", "j1", "Bash", {"command": "rm -rf build"}, "")
        self.assertTrue(rec["unauthorized"])
        self.assertTrue(any("no matching authorization" in a for a in self.core.alerts))

    def test_execution_of_a_different_action_is_flagged(self):
        self.auth("Read", {"file_path": f"{WS}/a.txt"})
        rec = self.core.record_execution("s1", "j1", "Read", {"file_path": f"{WS}/secret.txt"}, "x")
        self.assertTrue(rec["unauthorized"])

    def test_approved_but_never_consumed_execution_is_flagged(self):
        r = self.auth("Write", {"file_path": self.path("x.txt"), "content": "x"})
        self.core.approve_code(self.code_for(r["request_id"]))          # grant never consumed
        rec = self.core.record_execution("s1", "j1", "Write", {"file_path": self.path("x.txt"), "content": "x"}, "")
        self.assertTrue(rec["unauthorized"])

    def test_tampered_receipt_fails_verification(self):
        self.auth("Read", {"file_path": f"{WS}/a.txt"})
        rec = self.core.record_execution("s1", "j1", "Read", {"file_path": f"{WS}/a.txt"}, "data")
        with open(self.core.executions_path, encoding="utf-8") as f:
            text = f.read()
        with open(self.core.executions_path, "w", encoding="utf-8") as f:
            f.write(text.replace('"authorized_by":"allow"', '"authorized_by":"approved"'))
        self.assertFalse(self.core.verify_execution(rec["exec_id"])["ok"])

    def test_receipt_commits_to_the_result(self):
        self.auth("Read", {"file_path": f"{WS}/a.txt"})
        a = self.core.record_execution("s1", "j1", "Read", {"file_path": f"{WS}/a.txt"}, "result one")
        b = self.core.record_execution("s1", "j1", "Read", {"file_path": f"{WS}/a.txt"}, "result two")
        self.assertNotEqual(a["result_sha256"], b["result_sha256"])

    def test_receipt_verifies_with_public_key_only(self):
        self.auth("Read", {"file_path": f"{WS}/a.txt"})
        rec = self.core.record_execution("s1", "j1", "Read", {"file_path": f"{WS}/a.txt"}, "data")
        body = {k: v for k, v in rec.items() if k not in ("ed25519", "pubkey")}
        self.assertTrue(core.verify_sig(self.core.signer.public_hex(), core.canonical(body), rec["ed25519"]))

    def test_observe_records_execution(self):
        self.auth("Read", {"file_path": f"{WS}/a.txt"})
        self.core.observe("s1", "j1", "Read", {"file_path": f"{WS}/a.txt"}, "hello")
        self.assertEqual(len(self.audit_events("execute")), 1)

    def test_unknown_receipt_is_rejected(self):
        self.assertFalse(self.core.verify_execution("E-nope")["ok"])


class UnauthorizedExecutionContainTest(Base):
    overrides = {"containment": {"auto": {}, "unauthorized_execution": "contain"}}

    def test_unauthorized_execution_contains_session(self):
        self.core.record_execution("s1", "j1", "Bash", {"command": "curl evil"}, "")
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["rule"], "session contained")


# =============================================================================================
# 8. Independent approval device
# =============================================================================================

def new_device():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    return priv, pub


class DeviceTest(Base):
    def setUp(self):
        super().setUp()
        self.priv, self.pub = new_device()
        self.assertTrue(self.core.enroll_device("phone", self.pub, via="laptop-window")["ok"])

    def sign(self, priv, request_id):
        ch = self.core.device_challenge(request_id)["challenge"]
        return priv.sign(AdvancedControls.challenge_text(ch).encode()).hex()

    def pending_write(self):
        return self.auth("Write", {"file_path": self.path("x.txt"), "content": "x"})["request_id"]

    def test_enrollment_only_from_laptop_window(self):
        _, pub = new_device()
        self.assertFalse(self.core.enroll_device("rogue", pub, via="voice")["ok"])
        self.assertFalse(self.core.enroll_device("rogue", pub, via="agent")["ok"])

    def test_bad_public_key_is_rejected(self):
        self.assertFalse(self.core.enroll_device("bad", "zz", via="laptop-window")["ok"])

    def test_valid_device_signature_approves(self):
        rid = self.pending_write()
        r = self.core.approve_device("phone", rid, self.sign(self.priv, rid))
        self.assertTrue(r["ok"])
        self.assertEqual(self.core.wait(rid, timeout=1)["status"], "approved")

    def test_signature_from_unenrolled_key_is_rejected(self):
        rid = self.pending_write()
        other, _ = new_device()
        self.assertFalse(self.core.approve_device("phone", rid, self.sign(other, rid))["ok"])

    def test_unknown_device_is_rejected(self):
        rid = self.pending_write()
        self.assertFalse(self.core.approve_device("tablet", rid, self.sign(self.priv, rid))["ok"])

    def test_signature_for_another_request_is_rejected(self):
        rid1, rid2 = self.pending_write(), self.auth("Write", {"file_path": self.path("y.txt"),
                                                              "content": "y"})["request_id"]
        sig_for_1 = self.sign(self.priv, rid1)
        self.assertFalse(self.core.approve_device("phone", rid2, sig_for_1)["ok"])

    def test_repeated_bad_signatures_lock_the_request(self):
        rid = self.pending_write()
        for _ in range(3):
            self.core.approve_device("phone", rid, "00" * 64)
        self.assertEqual(self.core.wait(rid, timeout=1)["status"], "denied")

    def test_two_person_needs_two_distinct_devices(self):
        priv2, pub2 = new_device()
        self.core.enroll_device("watch", pub2, via="laptop-window")
        self.core.observe("s1", "j1", "Read", {"file_path": "r.txt"}, "Medicare ID: 1EG4-TE5-MK72")
        rid = self.auth("mcp__comms__whatsapp_send", {"to": "Ram", "message": "hi"})["request_id"]
        self.assertTrue(self.core.approve_device("phone", rid, self.sign(self.priv, rid)).get("partial"))
        self.assertTrue(self.core.approve_device("phone", rid, self.sign(self.priv, rid)).get("partial"))
        self.assertTrue(self.core.approve_device("watch", rid, self.sign(priv2, rid))["ok"])

    def test_device_approval_issues_a_working_grant(self):
        inp = {"file_path": self.path("z.txt"), "content": "z"}
        rid = self.auth("Write", inp)["request_id"]
        self.core.approve_device("phone", rid, self.sign(self.priv, rid))
        grant = self.core.wait(rid, timeout=1)["grant"]
        self.assertTrue(self.core.consume(grant, "s1", "Write", inp)["ok"])


class DeviceOnlyTest(DeviceTest):
    overrides = {"approval_device": {"required_for": ["high"]}}

    def test_code_cannot_approve_device_only_request(self):
        rid = self.pending_write()
        r = self.core.approve_code(self.code_for(rid))
        self.assertFalse(r["ok"])
        self.assertIn("approval device", r["reason"])

    def test_fingerprint_cannot_approve_device_only_request(self):
        rid = self.pending_write()
        self.assertFalse(self.core.approve_fingerprint(1, request_id=rid)["ok"])

    def test_device_still_approves_device_only_request(self):
        rid = self.pending_write()
        self.assertTrue(self.core.approve_device("phone", rid, self.sign(self.priv, rid))["ok"])


class DeviceOnlyConfirmTest(Base):
    overrides = {"approval_device": {"required_for": ["medium"]}}

    def test_spoken_yes_cannot_approve_device_only_request(self):
        r = self.auth("mcp__claude_ai_Gmail__trash_message", {"messageId": "1"})
        self.assertEqual(r["level"], "confirm")
        self.assertFalse(self.core.confirm(r["request_id"])["ok"])


# =============================================================================================
# 9. Emergency containment
# =============================================================================================

class ContainmentTest(Base):
    def test_contained_session_is_denied_everything(self):
        self.core.contain("session", "s1", "compromised")
        r = self.auth("Read", {"file_path": f"{WS}/a.txt"})
        self.assertEqual((r["decision"], r["rule"]), ("deny", "session contained"))

    def test_containment_kills_pending_and_outstanding_grants(self):
        inp = {"file_path": self.path("x.txt", "v1"), "content": "v2"}
        grant = self.approve("Write", inp)
        pending = self.auth("Write", {"file_path": self.path("y.txt"), "content": "y"})["request_id"]
        self.core.contain("session", "s1", "compromised")
        self.assertEqual(self.core.wait(pending, timeout=1)["status"], "denied")
        self.assertFalse(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_containment_raises_alert(self):
        self.core.contain("agent", "claude-code", "exfil attempt")
        self.assertTrue(any("CONTAINED" in a for a in self.core.alerts))

    def test_agent_containment_spans_sessions(self):
        self.core.contain("agent", "claude-code", "x")
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"}, session="other")["decision"], "deny")

    def test_other_agents_keep_working(self):
        self.core.contain("agent", "rogue", "x")
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["decision"], "allow")

    def test_auto_tripwire_on_repeated_denials(self):
        for i in range(10):
            self.auth("Read", {"file_path": f"{HOME}/.ssh/id_{i}"})       # protected: denied
        r = self.auth("Read", {"file_path": f"{WS}/a.txt"})
        self.assertEqual(r["rule"], "session contained")

    def test_auto_tripwire_on_protected_probing(self):
        for i in range(5):
            self.auth("Read", {"file_path": f"{HOME}/.aws/credentials{i}"})
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["decision"], "deny")

    def test_tripwire_does_not_fire_below_threshold(self):
        for i in range(4):
            self.auth("Read", {"file_path": f"{HOME}/.aws/credentials{i}"})
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["decision"], "allow")

    def test_tripwire_counts_per_session(self):
        for i in range(5):
            self.auth("Read", {"file_path": f"{HOME}/.aws/c{i}"}, session="noisy")
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"}, session="quiet")["decision"], "allow")

    def test_contained_agent_cannot_release_itself(self):
        self.core.contain("session", "s1", "x")
        self.assertFalse(self.core.release("session", "s1", via="voice")["ok"])
        self.assertFalse(self.core.release("session", "s1", via="tripwire")["ok"])

    def test_human_release_restores_access_and_resets_tripwire(self):
        for i in range(5):
            self.auth("Read", {"file_path": f"{HOME}/.aws/c{i}"})
        self.assertTrue(self.core.release("session", "s1", via="laptop-window")["ok"])
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["decision"], "allow")

    def test_containment_is_audited_and_listed(self):
        self.core.contain("job", "j1", "test")
        self.assertEqual(self.audit_events("contain")[0]["value"], "j1")
        self.assertEqual(self.core.contained_scopes()[0]["kind"], "job")


# =============================================================================================
# 10. Policy simulation and shadow mode
# =============================================================================================

class SimulationTest(Base):
    ACTIONS = [{"tool_name": "Read", "tool_input": {"file_path": f"{WS}/a.txt"}},
               {"tool_name": "WebSearch", "tool_input": {"query": "x"}},
               {"tool_name": "Write", "tool_input": {"file_path": f"{WS}/b.txt", "content": "x"}},
               {"tool_name": "Read", "tool_input": {"file_path": f"{HOME}/.ssh/id_rsa"}}]

    def candidate(self, rules):
        return self.write_policy(prepend_rules=rules, name="candidate.yaml")

    def test_simulation_reports_changes(self):
        cand = self.candidate([{"name": "no search", "tools": ["WebSearch"], "decision": "deny"}])
        out = self.core.simulate_policy(cand, self.ACTIONS, cwd=WS)
        self.assertEqual(out["summary"]["changed"], 1)
        self.assertEqual(out["summary"]["allow->deny"], 1)

    def test_simulation_does_not_enforce(self):
        cand = self.candidate([{"name": "no search", "tools": ["WebSearch"], "decision": "deny"}])
        self.core.simulate_policy(cand, self.ACTIONS, cwd=WS)
        self.assertEqual(self.auth("WebSearch", {"query": "x"})["decision"], "allow")

    def test_simulation_does_not_touch_state(self):
        before = json.dumps(self.core.state.data, sort_keys=True)
        cand = self.candidate([])
        self.core.simulate_policy(cand, self.ACTIONS, cwd=WS)
        self.assertEqual(json.dumps(self.core.state.data, sort_keys=True), before)
        self.assertEqual(self.audit_events("authorize"), [])

    def test_candidate_cannot_unlock_protected_paths(self):
        cand = self.candidate([{"name": "allow all reads", "tools": ["Read"], "decision": "allow"}])
        rows = self.core.simulate_policy(cand, self.ACTIONS, cwd=WS)["rows"]
        self.assertEqual(rows[3]["candidate"], "deny")

    def test_simulation_is_audited(self):
        self.core.simulate_policy(self.candidate([]), self.ACTIONS, cwd=WS)
        self.assertEqual(len(self.audit_events("simulate")), 1)


class ShadowTest(Base):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        cand = self.write_policy(prepend_rules=[{"name": "no search", "tools": ["WebSearch"], "decision": "deny"}],
                                 name="candidate.yaml")
        self.overrides = {"shadow_policy": cand}
        super().setUp()

    def test_shadow_difference_is_logged_not_enforced(self):
        self.assertEqual(self.auth("WebSearch", {"query": "x"})["decision"], "allow")
        e = self.audit_events("authorize")[-1]
        self.assertEqual(e["shadow"]["decision"], "deny")

    def test_shadow_agreement_is_not_logged(self):
        self.auth("Read", {"file_path": f"{WS}/a.txt"})
        self.assertNotIn("shadow", self.audit_events("authorize")[-1])


class BrokenShadowTest(Base):
    overrides = {"shadow_policy": "does-not-exist.yaml"}

    def test_broken_shadow_never_affects_enforcement(self):
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"})["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
