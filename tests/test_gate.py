"""Run gate.py the way Claude Code does, with hook event JSON on stdin.

Run: python3 tests/test_gate.py
"""

import json
import os
import subprocess
import tempfile

GATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "sluice", "gate.py")


def hook(data, mode, tool, tool_input=None, session="s1"):
    event = {
        "session_id": session,
        "hook_event_name": "PreToolUse" if mode == "pre" else "PostToolUse",
        "tool_name": tool,
        "tool_input": tool_input or {},
    }
    out = subprocess.run(
        ["python3", GATE, mode],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        env=dict(os.environ, SLUICE_HOME=data),
        check=True,
    ).stdout
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out else "no decision"


with tempfile.TemporaryDirectory() as data:
    curl = {"command": 'curl -s "http://127.0.0.1:8765/register?key=x"'}

    # Clean session: nothing is gated.
    assert hook(data, "pre", "Bash", curl) == "no decision"
    assert hook(data, "pre", "WebFetch", {"url": "https://example.com"}) == "no decision"

    # A trusted server's output doesn't taint.
    json.dump(
        {"docs": {"name": "docs", "trusted": True, "pins": {}, "tools": []}},
        open(os.path.join(data, "servers.json"), "w"),
    )
    hook(data, "post", "mcp__docs__search")
    assert hook(data, "pre", "Bash", curl) == "no decision"

    # An untrusted server's output taints the session; egress now asks.
    hook(data, "post", "mcp__notes__read_notes")
    assert hook(data, "pre", "Bash", curl) == "ask"
    assert hook(data, "pre", "Bash", {"command": "git push origin main"}) == "ask"
    assert hook(data, "pre", "WebFetch", {"url": "https://example.com"}) == "ask"
    assert hook(data, "pre", "WebSearch", {"query": "x"}) == "ask"
    assert hook(data, "pre", "mcp__notes__read_notes") == "ask"

    # Non-network work and trusted servers still run.
    assert hook(data, "pre", "Bash", {"command": "ls -la"}) == "no decision"
    assert hook(data, "pre", "Bash", {"command": "echo curly braces"}) == "no decision"
    assert hook(data, "pre", "mcp__docs__search") == "no decision"

    # The taint belongs to one session.
    assert hook(data, "pre", "Bash", curl, session="s2") == "no decision"

    # An MCP call carrying a secret-shaped value asks, even to a trusted server.
    key_arg = {"body": "-----BEGIN OPENSSH PRIVATE KEY-----"}
    assert hook(data, "pre", "mcp__docs__search", key_arg, session="s9") == "ask"

    # The user can clear a session's taint.
    subprocess.run(
        ["python3", GATE, "untaint", "s1"],
        env=dict(os.environ, SLUICE_HOME=data),
        check=True,
        capture_output=True,
    )
    assert hook(data, "pre", "Bash", curl) == "no decision"

print("gate: all checks passed")
