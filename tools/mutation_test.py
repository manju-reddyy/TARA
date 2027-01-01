#!/usr/bin/env python3
"""Mutation (sabotage) test for TARA.

Purpose: show that TARA's own test suite actually detects real regressions in
its safeguards, rather than merely passing. The harness introduces faults one
at a time -- each disables a single, named safeguard in tara/core.py -- reruns
the full suite after each, and confirms the suite turns red. A fault that the
suite still passes ("survived") is a gap in coverage and is reported as such.

The source tree is restored after every fault and again at exit, so running
this script leaves the repository byte-for-byte unchanged.

Usage:
    python tools/mutation_test.py                 # run, print summary
    python tools/mutation_test.py --log           # also write a dated record
    python tools/mutation_test.py --log PATH.md   # write the record to PATH

Exit status is 0 only if every fault was detected.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CORE = REPO / "tara" / "core.py"
SUITE_CMD = [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]
SUITE_TIMEOUT = 300  # seconds per run

# Each fault: (id, safeguard, old_snippet, new_snippet). old_snippet MUST occur
# exactly once in tara/core.py; the harness refuses to apply it otherwise, so a
# fault can never be silently mis-placed or double-counted.
MUTATIONS = [
    ("F01", "protected-path deny is absolute",
     'return "deny", "protected path", "critical"',
     'return "allow", "protected path", "critical"'),
    ("F02", "protected resource in shell command is denied",
     'return "deny", "protected resource in shell command", "critical"',
     'return "allow", "protected resource in shell command", "critical"'),
    ("F03", "default for unlisted actions is fail-closed (approve), not allow",
     'self.default = doc.get("default", "approve")',
     'self.default = doc.get("default", "allow")'),
    ("F04", "data labelled no-exfil may not leave the task",
     'return "deny", f"{label} data may not leave (read earlier in this task)", "critical"',
     'return "allow", f"{label} data may not leave (read earlier in this task)", "critical"'),
    ("F05", "two-person data egress is not silently downgraded to allow",
     'return "approve", f"{label} data leaving needs two approvers", "critical"',
     'return "allow", f"{label} data leaving needs two approvers", "critical"'),
    ("F06", "rate-limit overflow defaults to deny",
     'over = lim.get("over", "deny")',
     'over = lim.get("over", "allow")'),
    ("F07", "pending approval requests expire",
     'r.status = "expired"',
     'r.status = "pending"'),
    ("F08", "kill switch (freeze) blocks everything",
     "        if self.frozen():",
     "        if False:  # MUT F08"),
    ("F09", "expired grants are rejected at the execution boundary",
     '        if payload["exp"] < time.time():',
     '        if False:  # MUT F09'),
    ("F10", "used grants cannot be replayed",
     '            if payload["gid"] in self._used_grants:',
     '            if False:  # MUT F10'),
    ("F11", "execution-bound check rejects a changed target",
     '        if req.target_fp != target_fingerprint(tool_input, PATH_KEYS, req.cwd or None, target_state):',
     '        if False:  # MUT F11'),
]

_COUNTS = re.compile(r"Ran (\d+) tests?.*?(?:\n|\r\n?)+(OK|FAILED)(?:\s*\((.*?)\))?", re.S)


def run_suite() -> dict:
    """Run the full suite once; return {ran, ok, detail, returncode}."""
    t0 = time.time()
    proc = subprocess.run(SUITE_CMD, cwd=str(REPO), capture_output=True,
                          text=True, timeout=SUITE_TIMEOUT)
    out = proc.stdout + proc.stderr
    ran, ok, detail = None, None, ""
    m = _COUNTS.search(out)
    if m:
        ran = int(m.group(1))
        ok = (m.group(2) == "OK")
        detail = (m.group(3) or "").strip()
    return {"ran": ran, "ok": ok, "detail": detail,
            "returncode": proc.returncode, "secs": round(time.time() - t0, 1)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--log", nargs="?", const="AUTO", default=None,
                    help="write a dated Markdown record (optional path)")
    args = ap.parse_args()

    original = CORE.read_text(encoding="utf-8")
    orig_sha = hashlib.sha256(original.encode("utf-8")).hexdigest()

    # Baseline: the unmodified suite must be green, or the experiment is meaningless.
    print("Baseline run (no fault)...", flush=True)
    base = run_suite()
    print(f"  ran={base['ran']} result={'OK' if base['ok'] else 'FAILED'} "
          f"({base['secs']}s)\n", flush=True)
    if not base["ok"]:
        print("ABORT: baseline suite is not green; fix the suite before mutation testing.")
        return 2

    results = []
    try:
        for mid, desc, old, new in MUTATIONS:
            n = original.count(old)
            if n != 1:
                results.append((mid, desc, "SKIP", f"anchor found {n}x (expected 1)", None))
                print(f"{mid}  SKIP  anchor found {n}x -- {desc}", flush=True)
                continue
            CORE.write_text(original.replace(old, new, 1), encoding="utf-8")
            try:
                r = run_suite()
            finally:
                CORE.write_text(original, encoding="utf-8")  # restore immediately
            caught = (r["ok"] is False) or (r["returncode"] != 0)
            verdict = "CAUGHT" if caught else "SURVIVED"
            results.append((mid, desc, verdict, r.get("detail", ""), r))
            tag = "ok" if caught else "!! GAP"
            print(f"{mid}  {verdict:8} {tag}  ran={r['ran']} rc={r['returncode']} "
                  f"({r['secs']}s) -- {desc}", flush=True)
    finally:
        CORE.write_text(original, encoding="utf-8")
        assert hashlib.sha256(CORE.read_text(encoding='utf-8').encode()).hexdigest() == orig_sha, \
            "core.py was not restored cleanly!"

    applied = [r for r in results if r[2] != "SKIP"]
    caught = [r for r in applied if r[2] == "CAUGHT"]
    survived = [r for r in applied if r[2] == "SURVIVED"]
    skipped = [r for r in results if r[2] == "SKIP"]

    print(f"\nFaults applied: {len(applied)}   caught: {len(caught)}   "
          f"survived: {len(survived)}   skipped: {len(skipped)}")
    print(f"tara/core.py restored (sha256 {orig_sha[:12]}...), tree unchanged.")

    if args.log is not None:
        path = (REPO / "docs" / f"mutation-results-{_dt.date.today().isoformat()}.md") \
            if args.log == "AUTO" else Path(args.log)
        path.write_text(render_log(base, results, orig_sha), encoding="utf-8")
        print(f"Record written: {path}")

    return 0 if not survived and not skipped else 1


def render_log(base, results, orig_sha) -> str:
    now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rev = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=str(REPO),
                         capture_output=True, text=True).stdout.strip() or "n/a"
    applied = [r for r in results if r[2] != "SKIP"]
    caught = [r for r in applied if r[2] == "CAUGHT"]
    lines = [
        "# Mutation (sabotage) test results",
        "",
        "A reproducible check that TARA's test suite detects real regressions in its "
        "safeguards. Each fault disables one named safeguard in `tara/core.py`; the full "
        "suite is rerun after each and is expected to fail (the fault is *caught*). The "
        "source tree is restored after every fault.",
        "",
        "## Latest run",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| **Date (UTC)** | {now} |",
        f"| **Command** | `python tools/mutation_test.py --log` |",
        f"| **Baseline suite** | {base['ran']} tests, {'OK' if base['ok'] else 'FAILED'} |",
        f"| **Faults introduced** | {len(applied)} |",
        f"| **Faults detected by the suite** | {len(caught)} |",
        f"| **Faults that survived (coverage gaps)** | {len(applied) - len(caught)} |",
        f"| **Python** | {platform.python_implementation()} "
        f"{platform.python_version()} ({platform.system()}, {platform.machine()}) |",
        f"| **Software revision tested** | `{rev}` |",
        f"| **core.py sha256** | `{orig_sha}` |",
        "",
        "Each fault, the safeguard it disables, and whether the suite caught it:",
        "",
        "| ID | Safeguard disabled | Outcome |",
        "|----|--------------------|---------|",
    ]
    for mid, desc, verdict, detail, _ in results:
        mark = {"CAUGHT": "caught (suite went red)",
                "SURVIVED": "**SURVIVED -- coverage gap**",
                "SKIP": f"skipped ({detail})"}[verdict]
        lines.append(f"| {mid} | {desc} | {mark} |")
    lines += [
        "",
        "Reproduce with `python tools/mutation_test.py --log` from the repository root. "
        "The harness refuses to apply a fault whose anchor text is not found exactly once, "
        "and verifies `tara/core.py` is byte-for-byte restored on exit.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
