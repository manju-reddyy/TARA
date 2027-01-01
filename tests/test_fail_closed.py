"""Fail-closed defaults.

Two scenarios that pin TARA's behavior when a policy leaves a choice unstated.
Both are safeguards that a mutation test (tools/mutation_test.py) showed the rest
of the suite did not exercise: the default decision for an unlisted action, and
the default disposition when a rate limit is exceeded. In each case the safe
default is the stricter one, and these tests fail if it is weakened to "allow".

Run: python tests/test_fail_closed.py
"""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tara"))

import core  # noqa: E402


def _write(tmp, text):
    path = os.path.join(tmp, "policy.yaml")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class FailClosedDefaultTest(unittest.TestCase):
    """An action no rule mentions must need approval, never run unattended."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_unlisted_action_defaults_to_approve_not_allow(self):
        # A policy with no `default:` key and no matching rule.
        policy = core.Policy(_write(self.tmp, "rules: []\n"))
        self.assertEqual(policy.default, "approve")
        decision, _rule, _risk = policy.evaluate("SomeUnlistedTool", {"x": 1})
        self.assertEqual(decision, "approve")


class RateLimitOverflowDefaultTest(unittest.TestCase):
    """When a rate limit omits `over:`, exceeding it must deny, not allow."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        policy = _write(self.tmp, (
            "rules:\n"
            "  - name: allow ping\n"
            "    tools: [ping]\n"
            "    decision: allow\n"
            "limits:\n"
            "  - name: ping cap\n"          # deliberately no `over:` key
            "    tools: [ping]\n"
            "    max: 2\n"
            "    per: hour\n"))
        self.core = core.TaraCore(policy_path=policy,
                                  audit_path=os.path.join(self.tmp, "audit.jsonl"),
                                  secrets_dir=self.tmp)

    def test_overflow_defaults_to_deny(self):
        decisions = [self.core.authorize("j1", "s1", "agent", "ping", {"n": i})["decision"]
                     for i in range(3)]
        self.assertEqual(decisions, ["allow", "allow", "deny"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
