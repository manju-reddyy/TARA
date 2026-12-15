"""Concurrency tests: many simultaneous requests against TARA's limits.

Each test fires N requests at once from separate threads (released together by a barrier) and
checks that the limit still holds: no overspent budget, no double-used grant, no delegation chain
charged past its parent. Run: python tests/test_concurrency.py
"""
import os
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from test_advanced import WS, Base  # noqa: E402

N = 24


def hammer(fn, n=N):
    """Run fn(i) in n threads released at the same instant; return the results in order."""
    barrier = threading.Barrier(n)
    out = [None] * n

    def run(i):
        barrier.wait()
        out[i] = fn(i)
    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    return out


class ConcurrentLimitsTest(Base):
    overrides = {
        "budgets": [{"name": "weekly groceries", "tools": ["pay_groceries"], "limit": 100, "per": "week"}],
        "limits": [{"name": "exports", "tools": ["export_record"], "max": 5, "per": "hour", "over": "deny"}],
        "cumulative": [{"name": "transfers", "tools": ["transfer_funds"], "measure": "amount", "scope": "global",
                        "per": "day", "max": 100, "over": "deny"}]}
    prepend_rules = [{"name": "transfers", "tools": ["transfer_funds"], "decision": "allow", "risk": "low"},
                     {"name": "export", "tools": ["export_record"], "decision": "allow"},
                     {"name": "agent transfers", "tools": ["agent_pay"], "decision": "allow", "risk": "low"}]

    def allowed(self, results):
        return sum(1 for r in results if r["decision"] == "allow")

    def test_budget_is_not_overspent_by_simultaneous_payments(self):
        res = hammer(lambda i: self.auth("pay_groceries", {"amount": 10, "n": i}))
        self.assertLessEqual(self.allowed(res), 10)
        spent = sum(s["amount"] for s in self.core.state.data["spend"] if s["budget"] == "weekly groceries")
        self.assertLessEqual(spent, 100)

    def test_rate_limit_holds_under_simultaneous_requests(self):
        res = hammer(lambda i: self.auth("export_record", {"id": i}))
        self.assertEqual(self.allowed(res), 5)

    def test_cumulative_limit_holds_under_simultaneous_requests(self):
        res = hammer(lambda i: self.auth("transfer_funds", {"amount": 10, "n": i}, session=f"s{i}"))
        self.assertEqual(self.allowed(res), 10)

    def test_delegated_budget_holds_under_simultaneous_requests(self):
        self.core.register_agent("root", ["agent_pay"], budget=1000)
        self.core.delegate("root", "child", ["agent_pay"], budget=100)
        res = hammer(lambda i: self.auth("agent_pay", {"amount": 10, "n": i}, agent="child"))
        self.assertEqual(self.allowed(res), 10)
        self.assertLessEqual(self.core.state.data["agents"]["root"]["spent"], 100)

    def test_siblings_cannot_jointly_overspend_parent_concurrently(self):
        self.core.register_agent("root", ["agent_pay"], budget=100)
        for k in range(4):
            self.core.delegate("root", f"c{k}", ["agent_pay"], budget=100)
        res = hammer(lambda i: self.auth("agent_pay", {"amount": 10, "n": i}, agent=f"c{i % 4}"))
        self.assertEqual(self.allowed(res), 10)


class ConcurrentApprovalTest(Base):
    def test_grant_is_single_use_under_simultaneous_consumes(self):
        inp = {"file_path": self.path("x.txt", "v1"), "content": "v2"}
        grant = self.approve("Write", inp)
        res = hammer(lambda i: self.core.consume(grant, "s1", "Write", inp))
        self.assertEqual(sum(1 for r in res if r["ok"]), 1)

    def test_one_code_approves_once_under_simultaneous_submissions(self):
        r = self.auth("Write", {"file_path": self.path("x.txt"), "content": "x"})
        code = self.code_for(r["request_id"])
        res = hammer(lambda i: self.core.approve_code(code))
        self.assertEqual(sum(1 for x in res if x.get("ok")), 1)
        self.assertEqual(len([e for e in self.audit_events("approve")]), 1)

    def test_wrong_code_flood_locks_out(self):
        r = self.auth("Write", {"file_path": self.path("x.txt"), "content": "x"})
        real = self.code_for(r["request_id"])
        wrong = "000000" if real != "000000" else "111111"
        hammer(lambda i: self.core.approve_code(wrong))
        self.assertEqual(self.core.wait(r["request_id"], timeout=1)["status"], "denied")
        self.assertFalse(self.core.approve_code(real).get("ok"))

    def test_concurrent_delegated_approvals_cannot_exceed_child_budget(self):
        self.core.register_agent("root", ["pay_*"], budget=1000)
        self.core.delegate("root", "child", ["pay_*"], budget=100)
        rids = [self.auth("pay_vendor", {"amount": 60, "n": i}, agent="child")["request_id"] for i in range(2)]
        codes = [self.code_for(rid) for rid in rids]
        res = hammer(lambda i: self.core.approve_code(codes[i % 2]), n=2)
        self.assertEqual(sum(1 for x in res if x.get("ok")), 1)
        self.assertLessEqual(self.core.state.data["agents"]["child"]["spent"], 100)

    def test_concurrent_delegations_cannot_overcommit_parent(self):
        self.core.register_agent("root", ["pay_*"], budget=100)
        res = hammer(lambda i: self.core.delegate("root", f"c{i}", ["pay_*"], budget=60))
        # each child may be given up to the parent's remainder; spend is still capped at the parent
        self.assertTrue(all(r["ok"] for r in res))
        for i in range(N):
            self.auth("pay_vendor", {"amount": 60, "n": i}, agent=f"c{i}")
        self.assertLessEqual(self.core.state.data["agents"]["root"]["spent"], 100)

    def test_revocation_during_consume_storm_leaves_at_most_one_use(self):
        inp = {"file_path": self.path("x.txt", "v1"), "content": "v2"}
        grant = self.approve("Write", inp)

        def go(i):
            if i == 0:
                return self.core.revoke("session", "s1")
            return self.core.consume(grant, "s1", "Write", inp)
        res = hammer(go)
        self.assertLessEqual(sum(1 for r in res[1:] if r.get("ok")), 1)
        self.assertFalse(self.core.consume(grant, "s1", "Write", inp)["ok"])

    def test_slow_risk_agent_does_not_block_other_requests(self):
        import time
        gate = threading.Event()

        def slow(tool_name, tool_input, task, ahash):
            gate.wait(5)
            return {"decision": "allow", "risk": "low", "reason": "slow", "source": "test"}
        self.core.risk_assessor = slow
        t = threading.Thread(target=lambda: self.auth("WebFetch", {"url": "https://example.com"}))
        t.start()
        time.sleep(0.1)
        start = time.time()
        self.assertEqual(self.auth("Read", {"file_path": f"{WS}/a.txt"}, session="other")["decision"], "allow")
        self.assertLess(time.time() - start, 1.0)
        gate.set()
        t.join(5)

    def test_revocation_while_risk_agent_thinks_is_honored(self):
        gate = threading.Event()

        def slow(tool_name, tool_input, task, ahash):
            gate.wait(5)
            return {"decision": "allow", "risk": "low", "reason": "looks fine", "source": "test"}
        self.core.risk_assessor = slow
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.auth("WebFetch", {"url": "https://example.com"})))
        t.start()
        import time
        time.sleep(0.1)
        self.core.revoke("session", "s1", "revoked mid-assessment")
        gate.set()
        t.join(5)
        self.assertEqual(out["r"]["decision"], "deny")

    def test_audit_chain_stays_valid_under_concurrency(self):
        hammer(lambda i: self.auth("Read", {"file_path": f"{WS}/f{i}.txt"}, session=f"s{i}"))
        import core
        ok, n, msg = core.verify_audit(self.audit_path, self.core.signer.public_hex(), require_signed=True)
        self.assertTrue(ok, msg)


if __name__ == "__main__":
    unittest.main()
