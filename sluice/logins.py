"""Reuse the logins Claude Code holds for remote MCP servers, read-only.

Claude Code keeps them in ~/.claude/.credentials.json, or on macOS in the Keychain item
"Claude Code-credentials": one JSON object whose "mcpOAuth" section has an entry per server,
with "serverUrl", "accessToken" and "expiresAt" (milliseconds). The same object holds the
Claude account login; sluice keeps only the MCP section.

sluice never refreshes a token (that would rotate the one Claude Code holds) and never writes
one anywhere.
"""

import functools
import json
import os
import subprocess
import sys
import time

import pins

KEYCHAIN_ITEM = "Claude Code-credentials"


@functools.lru_cache(maxsize=1)
def mcp_logins():
    """Return Claude Code's MCP login entries, or {} when there are none."""
    path = os.path.expanduser("~/.claude/.credentials.json")
    if os.path.exists(path):
        stored = pins.load(path)
    elif sys.platform == "darwin":
        found = subprocess.run(
            ["security", "find-generic-password", "-s", KEYCHAIN_ITEM, "-w"],
            capture_output=True,
            text=True,
        )
        try:
            stored = json.loads(found.stdout)
        except ValueError:
            stored = {}
    else:
        stored = {}
    return stored.get("mcpOAuth", {})


def entries_for(url):
    return [
        entry
        for entry in mcp_logins().values()
        if entry.get("serverUrl", "").rstrip("/") == url.rstrip("/")
    ]


def signed_out(url):
    """Return True when Claude Code knows this server needs a login and has none."""
    entries = entries_for(url)
    return bool(entries) and not any(entry.get("accessToken") for entry in entries)


def token_for(url):
    """Return (access token or None, why there is none)."""
    signed_in = [entry for entry in entries_for(url) if entry.get("accessToken")]
    if not signed_in:
        return None, "it needs a login: sign in to it from Claude Code first"
    entry = max(signed_in, key=lambda entry: entry.get("expiresAt") or 0)
    if entry.get("expiresAt") and entry["expiresAt"] / 1000 < time.time():
        return None, "its login expired: use it in Claude Code, then review again"
    return entry["accessToken"], None
