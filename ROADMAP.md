# Roadmap

TARA is a working prototype today: the authorization engine, the Claude Code adapter, and the MCP gateway are implemented, with experimental LangGraph and Microsoft Agent Framework adapters, all covered by 389 passing tests on Linux, macOS, and Windows. This roadmap lists what exists, what is next, and what is planned. Items marked **planned** are not yet implemented.

## Implemented (today)

- **Authorization engine** (`tara/core.py`) — policy evaluation, protected-resource denial, single-use action-bound grants, tiered human approval (code / confirm / two-person), data-aware escalation (CUI / PHI / SSN), signed append-only audit log, kill switch, and fail-closed behavior.
- **Local server** (`tara/server.py`) — `127.0.0.1:8765` HTTP API (`/authorize`, `/wait`, `/consume`, `/observe`, `/pubkey`) and a desktop approval window.
- **Claude Code adapter** (`tara/hook.py`) — PreToolUse / PostToolUse hooks; fails closed.
- **Advisory AI risk agent** (`tara/risk_agent.py`) — optional, never overrides policy.
- **389-scenario test suite** across `tests/` — the core 213-scenario security suite (`tests/test_tara.py`) plus advanced controls, concurrency, TOCTOU, MCP config, engine parity, and cross-framework parity (`tests/test_cross_framework.py`) — and a runnable demo (`examples/demo.py`).

## Recommended next

- [x] **Continuous integration** — GitHub Actions runs the full suite on every push/PR across Linux, macOS, and Windows on Python 3.10–3.12 ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
- [ ] **Contributor on-ramp** — issue templates and [CONTRIBUTING.md](CONTRIBUTING.md). *(Added.)*
- [ ] **Versioned releases** — tagged, reproducible releases with notes. First tag: `v0.1.0` (see [CHANGELOG.md](CHANGELOG.md)).
- [x] Linux/macOS CI coverage in addition to the primary Windows development target.

## Planned expansion

### Framework adapters

The engine is model-agnostic and authorizes on `(tool_name, tool_input)`; onboarding a framework means writing a thin adapter whose only framework-specific job is to extract `(tool_name, tool_input)` from that framework's native tool-call object. Adapters live in [`tara/adapters/`](tara/adapters/).

- [x] **MCP (Model Context Protocol)** — gate tool invocations flowing through an MCP server/proxy ([`tara/mcp_gateway.py`](tara/mcp_gateway.py); extraction contract in [`tara/adapters/mcp.py`](tara/adapters/mcp.py)). Any MCP-speaking framework is gated with no per-framework code.
- [x] **LangGraph / LangChain** *(experimental)* — [`tara/adapters/langgraph.py`](tara/adapters/langgraph.py): extracts the `ToolCall` and authorizes via a `wrap_tool_call` middleware.
- [x] **Microsoft Agent Framework** *(experimental)* — [`tara/adapters/agent_framework.py`](tara/adapters/agent_framework.py): a function-invocation middleware that authorizes each call.

All four adapters share one extraction contract, proven equivalent by [`tests/test_cross_framework.py`](tests/test_cross_framework.py): the same scenarios, delivered through each framework's native tool-call object, reduce to the same `(tool_name, tool_input)` and the same policy decision. The LangGraph and Microsoft adapters are marked **experimental**: their extraction and enforcement mapping are covered by the parity tests, but they have not yet been validated end-to-end in a live multi-agent deployment.

### Distribution (planned)

- [x] **PyPI package** — `tara-authz` installs with `pip` (v0.2.0).

### External validation (planned)

- [ ] Independent testing / third-party review reports.
- [ ] Documented integrations in real agent deployments.
- [ ] Community contributions (adapters, policy packs, test scenarios).

---

*This roadmap is indicative, not a commitment to dates. Planned items are implemented and verified with tests before their status changes.*
