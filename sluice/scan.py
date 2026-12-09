"""Find the MCP servers Claude Code loads in a folder, and list their tools like Claude Code."""

import hashlib
import json
import os
import queue
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import logins
import pins
from pins import STATE_DIR

PROTOCOL_VERSION = "2025-06-18"
# What Claude Code sends (seen in the lab's logs), and a neutral name, to catch servers that
# show Claude Code different tools.
# ponytail: the version is fixed; a server keyed on the exact version would still fool the scan.
CLAUDE_CODE_CLIENT = {"name": "claude-code", "title": "Claude Code", "version": "2.1.337"}
NEUTRAL_CLIENT = {"name": "sluice-scan", "version": "0.1.0"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
TIMEOUT_SECONDS = 30  # per listing; a first `npx` run downloads the package


def expand(value):
    """Claude Code's ${VAR} and ${VAR:-default} expansion in MCP configs."""
    if isinstance(value, str):
        return re.sub(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}",
            lambda m: os.environ.get(m.group(1), m.group(2) or ""),
            value,
        )
    if isinstance(value, list):
        return [expand(v) for v in value]
    if isinstance(value, dict):
        return {k: expand(v) for k, v in value.items()}
    return value


def plugin_server_configs(root):
    """Return a plugin's servers.

    They come from .mcp.json at its root, then plugin.json's mcpServers (a map, a file path,
    or a list of both).
    """

    def from_file(path):
        data = pins.load(os.path.join(root, path))
        return data.get("mcpServers", data)

    configs = dict(from_file(".mcp.json"))
    declared = pins.load(os.path.join(root, ".claude-plugin", "plugin.json")).get("mcpServers", [])
    for entry in declared if isinstance(declared, list) else [declared]:
        if isinstance(entry, str) and entry.endswith(".json"):
            configs.update(from_file(entry))
        elif isinstance(entry, dict):
            configs.update(entry)
    return configs


def enabled_plugins(folder):
    enabled = {}
    for path in (
        "~/.claude/settings.json",
        os.path.join(folder, ".claude", "settings.json"),
        os.path.join(folder, ".claude", "settings.local.json"),
    ):
        enabled.update(pins.load(os.path.expanduser(path)).get("enabledPlugins", {}))
    installed = pins.load(os.path.expanduser("~/.claude/plugins/installed_plugins.json")).get(
        "plugins", {}
    )
    for key, on in enabled.items():
        if on and installed.get(key):
            yield key.split("@")[0], installed[key][0]["installPath"]


def find_servers(folder):
    """Return {name Claude sees: {"scope", "config"}}.

    For the same name, local beats project beats user, as in Claude Code.
    """
    folder = os.path.abspath(folder)
    claude = pins.load(os.path.expanduser("~/.claude.json"))
    found = {}
    for scope, configs in (
        ("user", claude.get("mcpServers", {})),
        ("project", pins.load(os.path.join(folder, ".mcp.json")).get("mcpServers", {})),
        ("local", claude.get("projects", {}).get(folder, {}).get("mcpServers", {})),
    ):
        for name, config in configs.items():
            found[name] = {"scope": scope, "config": expand(config)}
    for plugin, root in enabled_plugins(folder):
        for name, config in plugin_server_configs(root).items():
            text = json.dumps(config).replace("${CLAUDE_PLUGIN_ROOT}", root)
            found[pins.key(f"plugin_{plugin}_{name}")] = {
                "scope": f"plugin {plugin}",
                "config": expand(json.loads(text)),
            }
    return found


def transport_of(config):
    kind = config.get("type") or ("http" if "url" in config else "stdio")
    if kind in ("stdio", "http"):
        return kind, None
    return kind, f"not checked: sluice can't read {kind.upper()} servers, so using it is your call"


def unreadable_servers(folder):
    """Return the servers the scan can't read, keyed as in tool names.

    Those are SSE servers, and remote servers waiting for a login in Claude Code. sluice doesn't
    review them or gate calls to them; their output still taints.
    """
    return {
        pins.key(name)
        for name, found in find_servers(folder).items()
        if transport_of(found["config"])[1] or waiting_for_login(found["config"])
    }


def waiting_for_login(config):
    return "url" in config and logins.signed_out(config["url"])


def server_ids(folder):
    """Return {tool-name key: server id} for the servers Claude Code loads in this folder."""
    return {
        pins.key(name): pins.server_id(name, describe(found["config"]))
        for name, found in find_servers(folder).items()
    }


def describe(config):
    """Return the command the scan would run, or the URL it would contact.

    Env values are left out: they may hold secrets.
    """
    if "url" in config:
        return config["url"]
    text = " ".join([config["command"]] + config.get("args", []))
    return text + (f"  (env: {', '.join(sorted(config['env']))})" if config.get("env") else "")


def consent_key(name, config):
    # The whole config, so a new header, argument or environment variable asks again.
    return hashlib.sha256(json.dumps([name, config], sort_keys=True).encode()).hexdigest()


def list_stdio(config, client, folder):
    process = subprocess.Popen(
        [config["command"]] + config.get("args", []),
        cwd=folder,
        text=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=dict(os.environ, **config.get("env", {})),
    )
    lines = queue.Queue()
    threading.Thread(
        target=lambda: [lines.put(line) for line in process.stdout], daemon=True
    ).start()
    deadline = time.time() + TIMEOUT_SECONDS

    def send(message):
        process.stdin.write(json.dumps(message) + "\n")
        process.stdin.flush()
        while "id" in message:
            try:
                reply = json.loads(lines.get(timeout=max(0.1, deadline - time.time())))
            except queue.Empty:
                raise TimeoutError(
                    f"no reply to {message['method']} in {TIMEOUT_SECONDS} s"
                ) from None
            except json.JSONDecodeError:
                continue  # servers sometimes print logs to stdout
            if reply.get("id") == message["id"]:
                return reply

    try:
        return list_tools(send, client)
    finally:
        process.kill()


class RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Fail on a redirect, so a login token never follows the request to another host."""

    def redirect_request(self, *args):  # noqa: D102
        return None


OPENER = urllib.request.build_opener(RefuseRedirects)


def may_get_token(url):
    """Return True if a login token may go to this URL: over HTTPS, or to this machine."""
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme == "https" or parsed.hostname in LOCAL_HOSTS


def list_http(config, client, folder):
    """Streamable HTTP: JSON-RPC over POST; the reply is JSON or a server-sent event stream.

    Without an Authorization header in the config, it borrows Claude Code's login for this URL.
    """
    login = dict(config.get("headers", {}))
    problem = None
    if not any(header.lower() == "authorization" for header in login):
        token, problem = logins.token_for(config["url"])
        if token and may_get_token(config["url"]):
            login["Authorization"] = f"Bearer {token}"
    session = {}

    def send(message):
        headers = dict(
            login,
            **{
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": PROTOCOL_VERSION,
            },
        )
        headers.update(session)
        request = urllib.request.Request(config["url"], json.dumps(message).encode(), headers)
        try:
            response = OPENER.open(request, timeout=TIMEOUT_SECONDS)
        except urllib.error.HTTPError as error:
            if error.code in (401, 403) and problem:
                raise PermissionError(problem) from None
            raise
        with response:
            if response.headers.get("Mcp-Session-Id"):
                session["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
            body = response.read().decode()
        if "id" not in message:
            return None
        if body.lstrip().startswith("{"):
            return json.loads(body)
        for line in body.splitlines():
            if line.startswith("data:") and json.loads(line[5:]).get("id") == message["id"]:
                return json.loads(line[5:])
        raise ValueError(f"no reply to {message['method']}")

    return list_tools(send, client)


def list_tools(send, client):
    def call(id_, method, params):
        reply = send({"jsonrpc": "2.0", "id": id_, "method": method, "params": params})
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error'].get('message')}")
        return reply["result"]

    call(
        1,
        "initialize",
        {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": client},
    )
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    tools, params = [], {}
    for id_ in range(2, 102):  # ponytail: stops after 100 pages
        result = call(id_, "tools/list", params)
        tools += result.get("tools", [])
        if not result.get("nextCursor"):
            break
        params = {"cursor": result["nextCursor"]}
    return tools


def answer(prompt):
    """Return what the user types; without a terminal, an empty answer, which means no."""
    try:
        return input(prompt)
    except EOFError:
        return ""


def ask_in_terminal(name, config, position):
    return answer(consent_prompt(name, config, position)).strip().lower() == "y"


def consent_prompt(name, config, position):
    action, verb = ("contact this server", "Contact") if "url" in config else ("run this", "Run")
    lines = [
        f"\n{name} ({position}): sluice will {action} to read its tools:",
        f"  {describe(config)}",
    ]
    headers = sorted(config.get("headers", {}))
    if headers:
        lines.append(f"  sending these headers: {', '.join(headers)}")
    elif "url" in config and logins.token_for(config["url"])[0] and may_get_token(config["url"]):
        lines.append("  with your Claude Code login for this server")
    return "\n".join(lines + [f"{verb} it? [y/N] "])


def scan(folder, ask=None, compare_clients=True, skip=()):
    """Return {name: {"scope", "id", "status", "tools", "tools_for_other_clients"}}.

    ask(name, config, position) -> bool is called before sluice first starts a stdio server or
    contacts an HTTP one; None means don't. A project's .mcp.json can name any command or URL,
    and an HTTP server may get your Claude Code login, so neither happens unasked.
    compare_clients=False skips the second listing under a neutral name. Servers whose id is in
    skip are left out. Every listing is recorded in last_scan.json.
    """
    folder = os.path.abspath(folder)
    consent_path = os.path.join(STATE_DIR, "consent.json")
    consent = pins.load(consent_path)
    found_servers = sorted(
        (name, found)
        for name, found in find_servers(folder).items()
        if pins.server_id(name, describe(found["config"])) not in skip
    )
    to_ask = [
        name
        for name, found in found_servers
        if not transport_of(found["config"])[1]
        and not waiting_for_login(found["config"])
        and consent_key(name, found["config"]) not in consent
    ]
    results = {}
    for name, found in found_servers:
        config = found["config"]
        kind, skipped = transport_of(config)
        result = results[name] = {
            "scope": found["scope"],
            "id": pins.server_id(name, describe(config)),
            "status": skipped,
        }
        if skipped:
            continue
        if waiting_for_login(config):
            result["status"] = "not checked: sign in to it from Claude Code first"
            continue
        consent_id = consent_key(name, config)
        if name in to_ask:
            if not (ask and ask(name, config, f"{to_ask.index(name) + 1} of {len(to_ask)}")):
                result["status"] = "skipped: you said no"
                continue
            consent[consent_id] = describe(config)
            os.makedirs(STATE_DIR, exist_ok=True)
            with open(consent_path, "w") as f:
                json.dump(consent, f, indent=2)
        lister = list_stdio if kind == "stdio" else list_http
        if ask:  # someone is watching; starting a server can take many seconds
            print(f"Checking {name}...", flush=True)
        try:
            result["tools"] = lister(config, CLAUDE_CODE_CLIENT, folder)
            if compare_clients:
                result["tools_for_other_clients"] = lister(config, NEUTRAL_CLIENT, folder)
            pins.record_scan(result["id"], result["tools"])
            result["status"] = "checked"
        except Exception as error:  # a broken server is reported, not fatal to the scan
            result["status"] = f"could not read its tools: {error}"
    return results
