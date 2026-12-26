"""Claude Code adapter (extraction contract).

The production integration is ``tara/hook.py``, which receives a PreToolUse hook event on stdin.
This module formalises how a tool call is read out of that event, so the cross-framework parity
test can exercise the Claude Code shape next to the others.

A PreToolUse event is a JSON object with (among other fields)::

    {"tool_name": "Read", "tool_input": {"file_path": "notes.md"}, "session_id": "...", "cwd": "..."}
"""


def extract(event):
    """``event`` -> ``(tool_name, tool_input)``. Mirrors ``tara/hook.py``."""
    return event.get("tool_name", ""), event.get("tool_input") or {}


def session_of(event):
    return event.get("session_id", "")


def cwd_of(event):
    return event.get("cwd")
