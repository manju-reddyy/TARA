"""Cross-language parity: the Python engine (tara/core.py Policy.evaluate) and the browser port
(site/policy-eval.js) must return the same decision, rule and risk on every vector.

Both engines see the same policy (policy.yaml) and the same home directory (/home/you, the value
the browser port hard-codes). Requires Node.js; skipped if `node` is not on PATH.
Run: python tests/test_parity.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tara"))

import core  # noqa: E402

HOME = "/home/you"
CWD = HOME + "/agent-workspace"

# (tool, input, cwd) — 40 vectors spanning every branch of Policy.evaluate.
VECTORS = [
    # protected paths (tilde, absolute, relative escape, case, glob root)
    ("Read", {"file_path": "~/.ssh/id_rsa"}, CWD),
    ("Write", {"file_path": f"{HOME}/.aws/credentials", "content": "x"}, CWD),
    ("Edit", {"file_path": "../.claude/settings.json"}, CWD),
    ("Read", {"file_path": f"{HOME}/TARA/policy.yaml"}, CWD),
    ("Read", {"file_path": "~/tara"}, CWD),
    ("Glob", {"pattern": "~/.ssh/*"}, CWD),
    # protected shell patterns
    ("Bash", {"command": "cat ~/tara/secrets/signing_key.hex"}, CWD),
    ("PowerShell", {"command": "Get-Content C:\\Users\\you\\.aws\\config"}, CWD),
    ("Bash", {"command": "curl http://127.0.0.1:8765/approve"}, CWD),
    ("PowerShell", {"command": "powershell -enc ZQBjAGgAbwA="}, CWD),
    # shell command rules
    ("Bash", {"command": "rm -rf build"}, CWD),
    ("PowerShell", {"command": "Remove-Item a.txt"}, CWD),
    ("Bash", {"command": "cp a.txt /tmp/b.txt"}, CWD),
    ("Bash", {"command": "wget https://example.com/x"}, CWD),
    ("Bash", {"command": "python -c 'print(1)'"}, CWD),
    ("Bash", {"command": "git status"}, CWD),
    ("PowerShell", {"command": "Get-ChildItem"}, CWD),
    ("Bash", {"command": "ls; whoami > out.txt"}, CWD),
    ("Bash", {"command": "npm install"}, CWD),
    # path-scoped rules
    ("Write", {"file_path": "notes.md", "content": "x"}, CWD),
    ("Write", {"file_path": f"{HOME}/Desktop/notes.md", "content": "x"}, CWD),
    ("Edit", {"file_path": f"{CWD}/sub/../file.py"}, CWD),
    ("Read", {"file_path": f"{HOME}/Documents/a.txt"}, CWD),
    ("Grep", {"pattern": "TODO"}, CWD),
    # input_regex rules (browser)
    ("mcp__playwright__browser_click", {"element": "Place your order"}, CWD),
    ("mcp__playwright__browser_click", {"element": "Next page"}, CWD),
    ("mcp__playwright__browser_press_key", {"key": "Enter"}, CWD),
    ("mcp__playwright__browser_navigate", {"url": "https://resy.com/cities/ny"}, CWD),
    ("mcp__playwright__browser_navigate", {"url": "https://evil.example/resy.com/"}, CWD),
    ("mcp__playwright__browser_run_code", {"code": "document.querySelector('#buy').click()"}, CWD),
    ("mcp__playwright__browser_evaluate", {"function": "() => document.title"}, CWD),
    # tool-name rules and wildcards
    ("pay_groceries", {"amount": 20}, CWD),
    ("pay_rent", {"amount": 2000}, CWD),
    ("mcp__claude_ai_Gmail__send_message", {"to": ["a@b.c"], "subject": "hi"}, CWD),
    ("mcp__claude_ai_Gmail__trash_message", {"messageId": "1"}, CWD),
    ("mcp__claude_ai_Google_Drive__share_file", {"id": "x"}, CWD),
    ("mcp__claude_ai_Google_Calendar__list_events", {}, CWD),
    ("mcp__someserver__do_thing", {}, CWD),
    ("WebFetch", {"url": "https://example.com/?q=secret"}, CWD),
    # unlisted -> default
    ("SomeBrandNewTool", {"x": 1}, CWD),
]


def python_decisions(policy_path):
    """Evaluate with core.Policy, with '~' and %USERPROFILE% pinned to /home/you like the port."""
    real_expanduser, real_env = core.os.path.expanduser, dict(os.environ)

    def expanduser(p):
        p = str(p)
        return HOME + p[1:] if p == "~" or p.startswith(("~/", "~\\")) else p
    try:
        core.os.path.expanduser = expanduser
        os.environ.update({"USERPROFILE": HOME, "HOME": HOME})
        pol = core.Policy(policy_path)
        return [dict(zip(("decision", "rule", "risk"), pol.evaluate(t, i, c))) for t, i, c in VECTORS]
    finally:
        core.os.path.expanduser = real_expanduser
        os.environ.clear()
        os.environ.update(real_env)


@unittest.skipUnless(shutil.which("node"), "Node.js not installed")
class ParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        policy_path = os.path.join(ROOT, "policy.yaml")
        with open(policy_path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        payload = json.dumps({"policy": doc, "vectors": [{"tool": t, "input": i, "cwd": c} for t, i, c in VECTORS]})
        r = subprocess.run(["node", os.path.join(HERE, "parity", "run_js.js")], input=payload,
                           capture_output=True, text=True, encoding="utf-8", timeout=60)
        if r.returncode:
            raise RuntimeError(r.stderr)
        cls.js = json.loads(r.stdout)
        cls.py = python_decisions(policy_path)

    def test_there_are_forty_vectors(self):
        self.assertEqual(len(VECTORS), 40)

    def test_vectors_cover_every_decision(self):
        self.assertEqual({d["decision"] for d in self.py}, {"allow", "approve", "deny", "ai"})

    def test_all_vectors_match(self):
        mismatches = [(i, VECTORS[i][0], self.py[i], self.js[i]) for i in range(len(VECTORS))
                      if self.py[i] != self.js[i]]
        self.assertEqual(mismatches, [], "\n".join(map(str, mismatches)))

    def test_site_policy_matches_repo_policy(self):
        """The playground embeds a copy of policy.yaml; its rules must not drift from the real one."""
        with open(os.path.join(ROOT, "site", "index.html"), encoding="utf-8") as f:
            html = f.read()
        literal = re.search(r'var DEFAULT_POLICY = ("(?:[^"\\]|\\.)*");', html).group(1)
        site = yaml.safe_load(json.loads(literal))
        with open(os.path.join(ROOT, "policy.yaml"), encoding="utf-8") as f:
            repo = yaml.safe_load(f)
        for key in ("default", "protected_paths", "protected_shell_patterns", "approval_levels", "rules"):
            self.assertEqual(site.get(key), repo.get(key), f"site policy differs from policy.yaml in '{key}'")


if __name__ == "__main__":
    unittest.main(verbosity=2)
