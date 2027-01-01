"""Microsoft Agent Framework adapter.

In Microsoft Agent Framework a tool call is intercepted with function-invocation middleware. The
middleware receives a ``FunctionInvocationContext`` whose ``function.name`` is the tool name and
whose ``arguments`` are the (already validated) call arguments::

    async def middleware(context, next):
        name = context.function.name
        args = context.arguments            # a dict
        ...

A raw ``FunctionCallContent`` (as seen on streamed messages) carries ``name`` and ``arguments``,
where ``arguments`` may be a JSON string; ``extract_raw`` handles that. Extraction is one line.

Interception: block a call by setting ``context.result`` and returning WITHOUT awaiting
``next(context)`` (or raising the framework's termination error); allow it by awaiting
``next(context)``; require a human with the framework's approval mode
(``@tool(approval_mode="always_require")`` + ``to_function_approval_response(...)``). ``middleware()``
below builds such a function-invocation middleware whose decision logic is the shared ``authorize``.
"""
import json

from . import authorize as _authorize, enforce


def extract(context):
    """A ``FunctionInvocationContext`` -> ``(tool_name, tool_input)``."""
    name = context.function.name
    args = getattr(context, "arguments", None)
    if isinstance(args, str):
        args = json.loads(args or "{}")
    return name, (args or {})


def extract_raw(fc):
    """A raw ``FunctionCallContent`` (``name`` + ``arguments``, possibly a JSON string)."""
    args = getattr(fc, "arguments", None)
    if isinstance(args, str):
        args = json.loads(args or "{}")
    return fc.name, (args or {})


def authorize(context, tara, *, job_id="agent-framework", session_id="s",
              agent="agent-framework", cwd=None):
    """Extract the call from the middleware context and authorize it with TARA."""
    name, args = extract(context)
    return _authorize(tara, name, args, job_id=job_id, session_id=session_id, agent=agent, cwd=cwd)


def middleware(tara, *, job_id="agent-framework", session_id="s", agent="agent-framework",
               cwd=None, on_review=None):
    """Return an async function-invocation middleware ``(context, next)`` that authorizes each
    call with TARA before the function runs. Blocks by setting ``context.result`` and not calling
    ``next``; a review (human approval) is treated as a block unless ``on_review`` is supplied.
    """
    async def tara_function_middleware(context, next):   # noqa: A002  (framework's parameter name)
        resp = authorize(context, tara, job_id=job_id, session_id=session_id, agent=agent, cwd=cwd)

        async def allow():
            await next(context)

        def block(r):
            context.result = f"Blocked by TARA: {r.get('reason', 'denied')}. Do not retry another way."

        async def review(r):
            if on_review:
                await on_review(context, next, r)
            else:
                block(r)

        decision = resp.get("decision")
        if decision == "allow":
            await allow()
        elif decision == "pending":
            await review(resp)
        else:
            block(resp)

    return tara_function_middleware
