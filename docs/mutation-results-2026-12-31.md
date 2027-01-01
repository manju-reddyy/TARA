# Mutation (sabotage) test results

A reproducible check that TARA's test suite detects real regressions in its safeguards. Each fault disables one named safeguard in `tara/core.py`; the full suite is rerun after each and is expected to fail (the fault is *caught*). The source tree is restored after every fault.

## Latest run

| Field | Value |
|-------|-------|
| **Date (UTC)** | 2027-01-01T03:12:30Z |
| **Command** | `python tools/mutation_test.py --log` |
| **Baseline suite** | 391 tests, OK |
| **Faults introduced** | 11 |
| **Faults detected by the suite** | 11 |
| **Faults that survived (coverage gaps)** | 0 |
| **Python** | CPython 3.12.6 (Windows, AMD64) |
| **Software revision tested** | `8eae506` |
| **core.py sha256** | `d9a4885408eb2a9894cc4c0d40fa4145c74ac4bbff9a363abf93357a398eb981` |

Each fault, the safeguard it disables, and whether the suite caught it:

| ID | Safeguard disabled | Outcome |
|----|--------------------|---------|
| F01 | protected-path deny is absolute | caught (suite went red) |
| F02 | protected resource in shell command is denied | caught (suite went red) |
| F03 | default for unlisted actions is fail-closed (approve), not allow | caught (suite went red) |
| F04 | data labelled no-exfil may not leave the task | caught (suite went red) |
| F05 | two-person data egress is not silently downgraded to allow | caught (suite went red) |
| F06 | rate-limit overflow defaults to deny | caught (suite went red) |
| F07 | pending approval requests expire | caught (suite went red) |
| F08 | kill switch (freeze) blocks everything | caught (suite went red) |
| F09 | expired grants are rejected at the execution boundary | caught (suite went red) |
| F10 | used grants cannot be replayed | caught (suite went red) |
| F11 | execution-bound check rejects a changed target | caught (suite went red) |

Reproduce with `python tools/mutation_test.py --log` from the repository root. The harness refuses to apply a fault whose anchor text is not found exactly once, and verifies `tara/core.py` is byte-for-byte restored on exit.
