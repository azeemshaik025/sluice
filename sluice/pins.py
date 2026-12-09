"""What the user approved for each MCP server, and whether the server still matches it.

A server is identified by its name and what launches it (server_id), because Claude Code's
docs warn against trusting a server by name alone: another config can reuse the name.

~/.sluice/servers.json holds one entry per approved server id:
  {"name": str, "trusted": bool, "pins": {tool: hash}, "tools": [approved tool definitions]}
A server id missing from it is new: never approved.

~/.sluice/last_scan.json holds {server id: {tool: hash}} from the latest scan, so hooks
can tell that a server changed without starting it.
"""

import hashlib
import json
import os
import re

# Not ${CLAUDE_PLUGIN_DATA}: the review command runs in the user's own terminal,
# which never gets that variable.
STATE_DIR = os.environ.get("SLUICE_HOME") or os.path.expanduser("~/.sluice")
SERVERS_FILE = os.path.join(STATE_DIR, "servers.json")
LAST_SCAN_FILE = os.path.join(STATE_DIR, "last_scan.json")


def key(name):
    """Return a server's name as Claude Code writes it in tool names (mcp__<key>__<tool>)."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def server_id(name, launch):
    """Return the id for a server: its tool-name key plus a hash of its command or URL."""
    return f"{key(name)}#{hashlib.sha256(launch.encode()).hexdigest()[:12]}"


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Write aside, then swap in, so a hook running at the same moment never reads half a file.
    temporary = f"{path}.{os.getpid()}.tmp"
    with open(temporary, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    os.replace(temporary, path)


def fingerprint(tool):
    # The whole definition the model reads: description, schemas, annotations, and the rest.
    return hashlib.sha256(json.dumps(tool, sort_keys=True).encode()).hexdigest()


def pin_tools(tools):
    return {tool["name"]: fingerprint(tool) for tool in tools}


def compare(approved, current):
    """Return the tool names that changed, are new, or were removed between two pin sets."""
    return {
        "changed": sorted(
            name for name in current if name in approved and current[name] != approved[name]
        ),
        "new": sorted(name for name in current if name not in approved),
        "removed": sorted(name for name in approved if name not in current),
    }


def status(server, tools=None):
    """Return new (never approved), approved, or changed (approved once, different now).

    Without tools, the latest scan is the evidence; a server never scanned counts as unchanged.
    """
    entry = load(SERVERS_FILE).get(server)
    if not entry:
        return "new"
    current = pin_tools(tools) if tools is not None else load(LAST_SCAN_FILE).get(server)
    if current is None or current == entry["pins"]:
        return "approved"
    return "changed"


def record_scan(server, tools):
    scans = load(LAST_SCAN_FILE)
    scans[server] = pin_tools(tools)
    save(LAST_SCAN_FILE, scans)


def approve(server, tools):
    """Approve these tools. Re-approving a changed server keeps its trust setting."""
    servers = load(SERVERS_FILE)
    before = servers.get(server, {})
    servers[server] = {
        "name": server.split("#")[0],
        "trusted": before.get("trusted", False),
        "trust_decided": before.get("trust_decided", False),
        "pins": pin_tools(tools),
        "tools": tools,
    }
    save(SERVERS_FILE, servers)
    record_scan(server, tools)


def set_trust(name, trusted):
    """Mark the approved server with this name as trusted or not.

    Return the number of approved servers with that name; only 1 changes anything.
    """
    servers = load(SERVERS_FILE)
    matches = [server for server, entry in servers.items() if entry["name"] == key(name)]
    if len(matches) == 1:
        decide_trust(matches[0], trusted)
    return len(matches)


def decide_trust(server, trusted):
    """Record the user's answer on trusting an approved server, so the review asks only once."""
    servers = load(SERVERS_FILE)
    servers[server].update(trusted=trusted, trust_decided=True)
    save(SERVERS_FILE, servers)


def trust_undecided(server):
    entry = load(SERVERS_FILE).get(server, {})
    return bool(entry) and not entry.get("trusted") and not entry.get("trust_decided")


def approved_tools(server):
    return load(SERVERS_FILE).get(server, {}).get("tools", [])


def trusted_servers():
    """Return the ids of servers approved as trusted whose tools haven't changed since."""
    return {
        server
        for server, entry in load(SERVERS_FILE).items()
        if entry.get("trusted") and status(server) == "approved"
    }
