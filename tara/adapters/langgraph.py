"""LangGraph / LangChain adapter.

A tool call produced by a model in LangChain is a ``ToolCall`` TypedDict carried on
``AIMessage.tool_calls``::

    {"name": "read_file", "args": {"path": "/etc/passwd"}, "id": "call_1", "type": "tool_call"}

``args`` is an already-parsed dict (only the streaming ``ToolCallChunk`` carries a JSON string;
this adapter tolerates both). Extraction is therefore one line.

Recommended interception point (LangChain v1): an ``AgentMiddleware`` that overrides
``wrap_tool_call`` on ``create_agent`` — one choke point over every tool. Block a call by
returning a ``ToolMessage`` *without* invoking ``handler(request)``; allow it by calling the
handler; for the "needs human approval" case use LangGraph ``interrupt()`` and resume with
``Command(resume=...)``. ``guard()`` below builds such a middleware; its decision logic is the
same ``authorize`` every other adapter uses, so the two stay in lock-step.
"""
import json

from . import authorize as _authorize, enforce


def extract(tool_call):
    """A LangChain ``ToolCall`` dict -> ``(tool_name, tool_input)``."""
    name = tool_call["name"]
    args = tool_call.get("args")
    if isinstance(args, str):               # tolerate a streaming ToolCallChunk JSON string
        args = json.loads(args or "{}")
    return name, (args or {})


def authorize(tool_call, tara, *, job_id="langgraph", session_id="s", agent="langgraph", cwd=None):
    """Extract the call and authorize it with TARA. Returns the engine response dict."""
    name, args = extract(tool_call)
    return _authorize(tara, name, args, job_id=job_id, session_id=session_id, agent=agent, cwd=cwd)


def guard(tara, *, job_id="langgraph", session_id="s", agent="langgraph", cwd=None,
          on_review=None):
    """Return a LangChain v1 ``AgentMiddleware`` instance that authorizes every tool call.

    Lazily imports ``langchain`` so this module stays importable without it. ``on_review`` is
    called for the human-approval case; if not given, a review is treated as a block (fail closed
    until the host wires up ``interrupt()``-based approval).
    """
    from langchain.agents.middleware import AgentMiddleware     # type: ignore
    from langchain_core.messages import ToolMessage             # type: ignore

    def _blocked(resp, request):
        reason = resp.get("reason", "blocked by TARA")
        call_id = getattr(request, "tool_call_id", None) or getattr(request, "id", "")
        return ToolMessage(content=f"Blocked by TARA: {reason}. Do not retry another way.",
                           tool_call_id=call_id, status="error")

    class TaraMiddleware(AgentMiddleware):
        def wrap_tool_call(self, request, handler):
            call = {"name": getattr(request, "tool_name", None) or request.tool_call["name"],
                    "args": getattr(request, "tool_args", None) or request.tool_call.get("args", {})}
            resp = authorize(call, tara, job_id=job_id, session_id=session_id, agent=agent, cwd=cwd)
            return enforce(
                resp,
                on_allow=lambda: handler(request),
                on_deny=lambda r: _blocked(r, request),
                on_review=(lambda r: on_review(request, handler, r)) if on_review
                          else (lambda r: _blocked(r, request)),
            )

    return TaraMiddleware()
