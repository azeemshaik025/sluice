"""Flow check: once a session has read a secret, send data only to those allowed to read it.

A secret is a built-in sensitive file, a path the user marked, or output from a server the
user marked private. Each session keeps the set of secrets it has read; the set only grows.
Before a call that sends data out, every recipient must be allowed to read every secret in
the set, or the gate asks.

~/.sluice/flows.json:
  {"paths": [absolute path patterns], "private_servers": [names],
   "readers": {source: [recipients]}}
A source is an absolute path pattern or "server:<name>"; a recipient is an MCP server name or
a web host. Nobody is a reader by default, except a private server for its own output.
"""

import fnmatch
import json
import os
import re

from pins import STATE_DIR, key, load, save

FLOWS_FILE = os.path.join(STATE_DIR, "flows.json")
SENSITIVE_PATHS = [
    "~/.ssh/*",
    "~/.aws/*",
    "~/.netrc",
    "~/.npmrc",
    "*/.env",
    "*/.env.*",
    "*.pem",
    "*.key",
    "*/id_rsa*",
    "*/id_ed25519*",
    "*/credentials",
    "*/credentials.json",
    "*/.git-credentials",
]
# Committed templates of secret files, which Claude reads all the time while coding.
TEMPLATES = ["*.example", "*.sample", "*.template", "*.dist"]
# ponytail: common network tools only; `python -c` and DNS lookups get through.
NETWORK_COMMAND = re.compile(
    r"\b(curl|wget|nc|ncat|netcat|telnet|ssh|scp|sftp|rsync|ftp)\b|\bgit\s+push\b"
)
URL_HOST = re.compile(r"https?://([^/\s:'\"$)]+)")
# ponytail: any path-like word in a Bash command counts as a read, so `ls ~/.ssh` counts too.
PATH_WORD = re.compile(r"[~\w./-]+")
UNKNOWN_DESTINATION = "an unknown network destination"


def load_flows():
    data = load(FLOWS_FILE)
    return {
        "paths": data.get("paths", []),
        "private_servers": data.get("private_servers", []),
        "readers": data.get("readers", {}),
    }


def secret_path(path, cwd):
    """Return the absolute path if it is a secret, else None."""
    absolute = os.path.normpath(os.path.join(cwd, os.path.expanduser(path)))
    built_in = any(fnmatch.fnmatch(absolute, os.path.expanduser(p)) for p in SENSITIVE_PATHS)
    template = any(fnmatch.fnmatch(absolute, p) for p in TEMPLATES)
    marked = any(fnmatch.fnmatch(absolute, p) for p in load_flows()["paths"])
    return absolute if (built_in and not template) or marked else None


def server_of(event):
    """Return the MCP server's name as written in the tool name, or None for other tools."""
    tool = event["tool_name"]
    return tool.split("__")[1] if tool.startswith("mcp__") else None


def secrets_read(event):
    """Return the secrets this tool call reads."""
    tool, given, cwd = event["tool_name"], event.get("tool_input", {}), event.get("cwd", ".")
    server = server_of(event)
    if server:
        private = {key(name) for name in load_flows()["private_servers"]}
        return [f"server:{server}"] if server in private else []
    if tool == "Read":
        words = [given.get("file_path", "")]
    elif tool == "Grep":
        words = [given.get("path", "")]
    elif tool == "Bash":
        words = PATH_WORD.findall(given.get("command", ""))
    else:
        return []
    return sorted({found for word in words if word for found in [secret_path(word, cwd)] if found})


def session_secrets_path(session_id):
    return os.path.join(STATE_DIR, "secrets_read", os.path.basename(session_id))


def session_secrets(session_id):
    try:
        with open(session_secrets_path(session_id)) as f:
            return json.load(f)["sources"]
    except FileNotFoundError:
        return []


def record(event):
    """Add the secrets this call read to the session's set."""
    before = session_secrets(event["session_id"])
    sources = sorted(set(before) | set(secrets_read(event)))
    if sources != before:
        save(session_secrets_path(event["session_id"]), {"sources": sources})


def recipients(event):
    """Return who receives data if this call runs: MCP server names, web hosts."""
    tool, given = event["tool_name"], event.get("tool_input", {})
    server = server_of(event)
    if server:
        return [server]
    if tool == "WebFetch":
        return URL_HOST.findall(given.get("url", "")) or [UNKNOWN_DESTINATION]
    if tool == "WebSearch":
        return ["web search"]
    command = given.get("command", "") if tool == "Bash" else ""
    if NETWORK_COMMAND.search(command):
        return URL_HOST.findall(command) or [UNKNOWN_DESTINATION]
    return []


def readers_of(source, flows):
    readers = {source[len("server:") :]} if source.startswith("server:") else set()
    for pattern, allowed in flows["readers"].items():
        if pattern == source or fnmatch.fnmatch(source, pattern):
            readers.update(allowed)
    return readers


def violation(event):
    """Return (source, recipient) for the first secret this call would send, or None.

    A Bash command can read and send in one go, so its own reads count too.
    """
    sources = set(session_secrets(event["session_id"]))
    if event["tool_name"] == "Bash":
        sources.update(secrets_read(event))
    flows = load_flows()
    for recipient in recipients(event):
        for source in sorted(sources):
            if recipient not in readers_of(source, flows):
                return source, recipient
    return None


def describe(source):
    if source.startswith("server:"):
        return f"output from the private MCP server '{source[len('server:') :]}'"
    home = os.path.expanduser("~")
    return "~" + source[len(home) :] if source.startswith(home + os.sep) else source


def add_path(path, cwd="."):
    flows = load(FLOWS_FILE)
    absolute = os.path.normpath(os.path.join(cwd, os.path.expanduser(path)))
    flows["paths"] = sorted(set(flows.get("paths", [])) | {absolute})
    save(FLOWS_FILE, flows)
    return absolute


def add_private_server(name):
    flows = load(FLOWS_FILE)
    flows["private_servers"] = sorted(set(flows.get("private_servers", [])) | {key(name)})
    save(FLOWS_FILE, flows)


def allow(recipient, source, cwd="."):
    """Let recipient read source: a private server's name, or a path (patterns allowed)."""
    flows = load(FLOWS_FILE)
    if key(source) in flows.get("private_servers", []):
        source = f"server:{key(source)}"
    else:
        source = os.path.normpath(os.path.join(cwd, os.path.expanduser(source)))
    readers = flows.setdefault("readers", {})
    readers[source] = sorted(set(readers.get(source, [])) | {recipient})
    save(FLOWS_FILE, flows)
    return source
