"""Framework adapters for TARA.

The authorization engine (``tara/core.py``) decides on ``(tool_name, tool_input)`` and is
independent of the agent framework that produced the call. Onboarding a framework is therefore a
thin adapter that does two things:

  1. ``extract(native_call) -> (tool_name, tool_input)`` — pull the tool name and its arguments
     out of that framework's native tool-call object; and
  2. hand those to ``TaraCore.authorize(...)`` and map the returned decision to the framework's
     own allow / block / human-approval mechanism.

Because step 2 is identical for every framework, the only framework-specific code is the one-line
extraction in step 1. That is what makes TARA model- and framework-independent, and it is what
``tests/test_cross_framework.py`` proves: the same scenarios, delivered through every framework's
native object, reduce to the same ``(tool_name, tool_input)`` and so to the same engine decision.

Production integrations already in the tree:
  * Claude Code  -> ``tara/hook.py``        (PreToolUse / PostToolUse hooks)
  * MCP servers  -> ``tara/mcp_gateway.py`` (stdio JSON-RPC gateway)

This package centralises the extraction contract and adds the LangGraph and Microsoft Agent
Framework adapters (``tara.adapters.langgraph`` and ``tara.adapters.agent_framework``). The
adapters never import the engine; the caller passes a ``tara`` object exposing
``authorize(job_id, session_id, agent, tool_name, tool_input, cwd=None)`` (a ``TaraCore`` or the
HTTP client used by the hook and the gateway).
"""

#: The engine's policy decisions. ``authorize`` collapses ``approve``/``ai`` to ``pending``
#: (a human-approval request is opened); ``Policy.evaluate`` returns the finer-grained value.
POLICY_DECISIONS = ("allow", "approve", "deny", "ai")


def authorize(tara, tool_name, tool_input, *, job_id="adapter", session_id="s",
              agent="adapter", cwd=None):
    """Authorize one extracted call with TARA. Returns the engine's response dict
    (``{"decision": "allow"|"deny"|"pending", ...}``)."""
    return tara.authorize(job_id, session_id, agent, tool_name, tool_input, cwd)


def enforce(response, *, on_allow, on_deny, on_review):
    """Map a TARA ``authorize`` response to a framework action.

    ``on_allow()``  — the call may proceed.
    ``on_review(response)`` — a human must approve first (engine returned ``pending``); the
        framework should pause for its human-in-the-loop step, then re-check.
    ``on_deny(response)`` — the call is refused and must not reach the tool.

    Anything that is not an explicit ``allow`` or ``pending`` is treated as a denial (fail closed).
    """
    decision = response.get("decision")
    if decision == "allow":
        return on_allow()
    if decision == "pending":
        return on_review(response)
    return on_deny(response)
