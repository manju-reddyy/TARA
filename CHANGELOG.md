# Changelog

All notable changes to TARA are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims
to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it
reaches 1.0.

## [0.2.0] — 2026-12-14

### Added
- **Advanced controls** (`tara/controls.py`): delegation with authority attenuation (a sub-agent gets a subset of its parent's tools, budget and time, to a configurable depth, with spending charged up the chain); cumulative limits by count, amount or risk; zero-standing-privilege leases; revocation and automatic containment after repeated denials; approvals signed by an independently enrolled device; signed execution receipts linked to the authorization that permitted them; and shadow-policy simulation.
- **Approval-to-execution re-check** (`bound_write`): a TARA-managed write re-verifies the approved target through the same open file handle and refuses if it changed after approval.
- **MCP authorization gateway** (`tara/mcp_gateway.py`) and a checker for MCP servers configured outside it (`tools/check_mcp_config.py`).
- **Test suites**: advanced controls, concurrency, time-of-check/time-of-use, Python/JavaScript parity (40 vectors), and MCP configuration. CI runs all suites on Linux, macOS and Windows.
- **pip packaging**: `pip install tara-authz`, with commands `tara-init`, `tara-server`, `tara-hook`, `tara-mcp-gateway` and `tara-verify`. An installed TARA keeps its policy, audit log and keys in `TARA_HOME` (default `~/.tara`).
- `CITATION.cff` for citing the software.

### Fixed
- Concurrent requests could jointly exceed a spending limit, and separate approvals could jointly exceed a sub-agent's budget; both checks are now atomic.
- Concurrent saves of the state file could crash on Windows.

## [0.1.0] — 2026-11-14

First public release of the working prototype.

### Added
- **Authorization engine** (`tara/core.py`): policy evaluation with first-match-wins rules; hard-denied protected paths and shell patterns; single-use, action-bound, session-bound, time-limited grants; tiered biometric human approval (fingerprint; two-person via two different enrolled fingerprints; a lighter confirm for medium risk; one-time-code fallback); data-aware escalation for CUI, PHI, and SSN-shaped data; append-only Ed25519-signed audit log; kill switch; and fail-closed behavior throughout.
- **Local authorization server** (`tara/server.py`): loopback HTTP API (`/authorize`, `/wait`, `/consume`, `/observe`, and `GET /pubkey`) plus a desktop approval window that shows each pending request (with a fallback one-time code).
- **Claude Code adapter** (`tara/hook.py`): PreToolUse and PostToolUse hooks that route every tool call through TARA and fail closed if it is unreachable.
- **Advisory AI risk agent** (`tara/risk_agent.py`): an optional, tool-less reviewer that can classify an action in context but never overrides policy or a required approval.
- **Security test suite** (`tests/test_tara.py`): 213 passing attack/failure scenarios.
- **Runnable demonstration** (`examples/demo.py`) and annotated output in `docs/DEMO.md`.
- **Documentation**: README, INSTALL, SECURITY, CONTRIBUTING, ROADMAP, a dated TEST_RESULTS report, and an architecture diagram (`docs/architecture.svg`).
- **Project scaffolding**: Apache-2.0 license, GitHub Actions CI, issue templates, and staged `pyproject.toml` for future PyPI distribution.

### Security
- Verified invariants under test: approval cannot unlock protected resources; the agent's own text never counts as approval; grants cannot be replayed or reused for a different action; the hook denies when TARA is down or frozen.

[0.2.0]: https://github.com/manju-reddyy/tara/releases/tag/v0.2.0
[0.1.0]: https://github.com/manju-reddyy/tara/releases/tag/v0.1.0
