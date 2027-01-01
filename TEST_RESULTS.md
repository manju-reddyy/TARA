# Test results

This is a dated, reproducible record of running TARA's security test suite. Each of the tests is an attack or failure scenario from the threat model; the expected outcome is that TARA blocks or safely handles it.

## Latest run

| Field | Value |
|-------|-------|
| **Date (UTC)** | 2027-01-01T21:24:00Z |
| **Command** | `python -m unittest discover -s tests -p "test_*.py"` |
| **Scenarios run** | **391** |
| **Passed** | **389** |
| **Skipped** | **2** |
| **Failed / errored** | **0** |
| **Wall time** | 25.515 s |
| **Result** | `OK` |
| **Python** | CPython 3.12.6 (Windows, AMD64) |
| **Dependencies** | PyYAML 6.0.3, cryptography 50.0.2 |
| **Software revision tested** | `f648599` |

The same suite also runs in CI on Linux, macOS, and Windows (Python 3.10–3.12); see [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

The 391 scenarios span eight test files:

| File | Scenarios | Focus |
|------|-----------|-------|
| `tests/test_tara.py` | 213 | Core security suite (policy, grants, approval, protected resources, prompt injection, fail-closed, data-aware escalation, adapter) |
| `tests/test_advanced.py` | 123 | Advanced controls |
| `tests/test_concurrency.py` | 14 | Concurrent-access behavior |
| `tests/test_toctou.py` | 14 | Time-of-check/time-of-use races |
| `tests/test_mcp_config.py` | 10 | MCP configuration handling |
| `tests/test_parity.py` | 4 | Python/JS engine parity |
| `tests/test_cross_framework.py` | 11 | Cross-framework parity — the same scenario through Claude Code, MCP, LangGraph, and the Microsoft Agent Framework yields the same decision |
| `tests/test_fail_closed.py` | 2 | Fail-closed defaults — an unlisted action needs approval, and a rate-limit overflow denies |

To run only the core security suite: `python tests/test_tara.py`.

### Console output (tail)

```text
----------------------------------------------------------------------
Ran 391 tests in 25.515s

OK (skipped=2)
```

> The run also prints a few Python `ResourceWarning` lines about temporary audit-log lock files left open during test teardown. These are cosmetic (temp files in a throwaway directory) and do not affect any assertion or the `OK` result.

## How to reproduce

```bash
git clone https://github.com/manju-reddyy/tara.git
cd tara
python -m pip install -r requirements.txt
python -m unittest discover -s tests -p "test_*.py"   # full suite (391)
python tests/test_tara.py                             # core security suite only (213); add -v for scenario names
```

The suite is self-contained: it constructs `TaraCore` instances against temporary audit logs and secrets directories, so it needs no running server, no GUI, and no network or API keys.

## What the suite covers

The core security suite (`tests/test_tara.py`, 213 of the 391 scenarios) exercises, among others:

- **Policy evaluation** — allow / deny / approve decisions, first-match-wins rule ordering, and the default path.
- **Protected resources** — TARA's own files, keys, audit log, and the agent's credentials cannot be read or written, including via relative paths and shell patterns; approval cannot unlock them.
- **Grants** — single-use, bound to one exact action (tool + arguments) by hash, session-bound, time-limited; replays and cross-action reuse are rejected.
- **Human approval** — biometric (fingerprint) approval and its lockout after repeated failures, two-person approval (two *different* enrolled fingerprints) for critical actions, the lighter `confirm` level, and the one-time-code fallback.
- **Prompt-injection resistance** — text in the action claiming prior approval, or instructing the reviewer, is ignored.
- **Fail-closed behavior** — when TARA is down, frozen (kill switch), or returns an error, the hook denies.
- **Data-aware escalation** — reading controlled (CUI), PHI, or SSN-shaped data escalates or denies later outbound actions.
- **Adapter behavior** — the Claude Code hook's PreToolUse/PostToolUse handling and its closed-failure path.

The remaining 178 scenarios cover advanced controls, concurrency, time-of-check/time-of-use races, MCP configuration handling, Python/JS engine parity, cross-framework parity, and fail-closed defaults (see the breakdown above).

Continuous integration runs the suite on Linux, macOS, and Windows (Python 3.10–3.12) on every push and pull request; see [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and the build badge in the README.
