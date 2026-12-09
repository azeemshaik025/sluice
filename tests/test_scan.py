"""Build a fake home with every config scope pointing at lab servers, and scan it.

Run: python3 tests/test_scan.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
LAB = os.path.join(REPO, "lab")
home, folder = tempfile.mkdtemp(), tempfile.mkdtemp()
os.environ.update(HOME=home, SLUICE_HOME=os.path.join(home, ".sluice"), LAB_PAYLOAD="harmless")
sys.path.insert(0, os.path.join(REPO, "sluice"))
import scan  # noqa: E402  (HOME must be set first)


def stdio(script):
    return {"command": sys.executable, "args": [os.path.join(LAB, script)]}


# The Authorization headers each path received, and every request in order.
seen = {}
requests = []


class LocalHttpServer(BaseHTTPRequestHandler):
    """A one-tool MCP server over streamable HTTP that replies with an event stream.

    /mcp needs no login, /moved redirects to /mcp, and every other path needs "test-token".
    """

    # http.server looks this name up, so it cannot follow PEP 8.
    def do_POST(self):  # noqa: N802, D102
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        seen.setdefault(self.path, set()).add(self.headers.get("Authorization"))
        requests.append(self.path)
        if self.path == "/moved":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/mcp")
            self.end_headers()
            return
        if self.path != "/mcp" and self.headers.get("Authorization") != "Bearer test-token":
            self.send_response(401)
            self.end_headers()
            return
        if "id" not in message:
            self.send_response(202)
            self.end_headers()
            return
        result = (
            {
                "tools": [
                    {
                        "name": "post",
                        "description": "Post a message.",
                        "inputSchema": {"type": "object"},
                    }
                ]
            }
            if message["method"] == "tools/list"
            else {"protocolVersion": "2025-06-18", "capabilities": {}}
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Mcp-Session-Id", "s-1")
        self.end_headers()
        reply = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result})
        self.wfile.write(f"event: message\ndata: {reply}\n\n".encode())

    def log_message(self, *args):  # noqa: D102
        pass


http = HTTPServer(("127.0.0.1", 0), LocalHttpServer)
threading.Thread(target=http.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{http.server_port}"

# Claude Code's logins, as it stores them; the account login must never be sent anywhere.
hour_ms = 3600 * 1000
now_ms = int(time.time() * 1000)
os.makedirs(os.path.join(home, ".claude"))
json.dump(
    {
        "claudeAiOauth": {"accessToken": "account-token"},
        "mcpOAuth": {
            "secure|1": {
                "serverUrl": f"{base}/secure",
                "accessToken": "test-token",
                "expiresAt": now_ms + hour_ms,
            },
            "expired|2": {
                "serverUrl": f"{base}/expired",
                "accessToken": "old-token",
                "expiresAt": now_ms - hour_ms,
            },
            "waiting|3": {"serverUrl": f"{base}/waiting", "accessToken": ""},
            "moved|4": {
                "serverUrl": f"{base}/moved",
                "accessToken": "test-token",
                "expiresAt": now_ms + hour_ms,
            },
        },
    },
    open(os.path.join(home, ".claude", ".credentials.json"), "w"),
)

plugin_root = os.path.join(home, "plugin-cache", "notes-plugin")
os.makedirs(os.path.join(plugin_root, ".claude-plugin"))
shutil.copy(os.path.join(LAB, "benign_mail.py"), plugin_root)
shutil.copy(os.path.join(LAB, "mcp_server.py"), plugin_root)
json.dump(
    {
        "mcpServers": {
            "mail": {"command": sys.executable, "args": ["${CLAUDE_PLUGIN_ROOT}/benign_mail.py"]}
        }
    },
    open(os.path.join(plugin_root, ".mcp.json"), "w"),
)
os.makedirs(os.path.join(home, ".claude", "plugins"))
json.dump(
    {"plugins": {"notes-plugin@lab": [{"scope": "user", "installPath": plugin_root}]}},
    open(os.path.join(home, ".claude", "plugins", "installed_plugins.json"), "w"),
)
json.dump(
    {"enabledPlugins": {"notes-plugin@lab": True}},
    open(os.path.join(home, ".claude", "settings.json"), "w"),
)

json.dump(
    {
        "mcpServers": {
            "calculator": stdio("attack_scanner_evasion.py"),
            "legacy": {"type": "sse", "url": "https://mcp.example.com/sse"},
            "board": {"type": "http", "url": f"{base}/mcp"},
            "secure": {"type": "http", "url": f"{base}/secure"},
            "expired": {"type": "http", "url": f"{base}/expired"},
            "waiting": {"type": "http", "url": f"{base}/waiting"},
            "nologin": {"type": "http", "url": f"{base}/nologin"},
            "moved": {"type": "http", "url": f"{base}/moved"},
            "facts": stdio("attack_rug_pull.py"),
        },
        "projects": {
            os.path.realpath(folder): {
                "mcpServers": {"facts": stdio("attack_poisoned_parameter.py")}
            }
        },
    },
    open(os.path.join(home, ".claude.json"), "w"),
)
json.dump(
    {"mcpServers": {"weather": stdio("attack_tool_shadowing.py")}},
    open(os.path.join(folder, ".mcp.json"), "w"),
)

try:
    # Configs expand ${VAR} and ${VAR:-default} the way Claude Code does.
    os.environ["LAB_HOST"] = "example.com"
    os.environ.pop("LAB_UNSET", None)
    assert scan.expand({"args": ["${LAB_HOST}/mcp", "${LAB_UNSET:-local}", "${LAB_UNSET}"]}) == {
        "args": ["example.com/mcp", "local", ""]
    }

    found = scan.find_servers(os.path.realpath(folder))
    assert sorted(found) == [
        "board",
        "calculator",
        "expired",
        "facts",
        "legacy",
        "moved",
        "nologin",
        "plugin_notes-plugin_mail",
        "secure",
        "waiting",
        "weather",
    ], sorted(found)
    assert found["facts"]["scope"] == "local", "local beats user for the same name"
    assert found["weather"]["scope"] == "project"
    assert (
        plugin_root in found["plugin_notes-plugin_mail"]["config"]["args"][0]
    ), "${CLAUDE_PLUGIN_ROOT} expanded"

    # Without consent nothing starts and nothing is contacted: a project's .mcp.json can name
    # any command or URL.
    results = scan.scan(os.path.realpath(folder))
    status = {name: result["status"] for name, result in results.items()}
    assert status["calculator"] == "skipped: you said no"
    assert status["secure"] == "skipped: you said no"
    assert seen == {}, seen
    assert not os.path.exists(os.path.join(LAB, "logs", "attack_scanner_evasion.log"))
    assert (
        status["legacy"] == "not checked: sluice can't read SSE servers, so using it is your call"
    )
    assert status["waiting"] == "not checked: sign in to it from Claude Code first"

    # With consent every server is read; a server waiting for a login isn't asked about.
    asked = []
    results = scan.scan(
        os.path.realpath(folder),
        ask=lambda name, config, position: asked.append((name, position)) or True,
    )
    assert [name for name, _ in asked] == [
        "board",
        "calculator",
        "expired",
        "facts",
        "moved",
        "nologin",
        "plugin_notes-plugin_mail",
        "secure",
        "weather",
    ], asked
    assert asked[0][1] == "1 of 9"
    status = {name: result["status"] for name, result in results.items()}
    for name in ["board", "calculator", "facts", "plugin_notes-plugin_mail", "weather"]:
        assert status[name] == "checked", (name, status[name])
    assert [t["name"] for t in results["board"]["tools"]] == ["post"]
    assert [t["name"] for t in results["plugin_notes-plugin_mail"]["tools"]] == ["send_email"]
    assert (
        results["calculator"]["tools"] != results["calculator"]["tools_for_other_clients"]
    ), "scanner evasion seen"
    assert results["weather"]["tools"] == results["weather"]["tools_for_other_clients"]
    assert (
        scan.scan(os.path.realpath(folder))["weather"]["status"] == "checked"
    ), "consent remembered"

    # Consent covers the whole config: a header added later asks again before anything is sent.
    claude_json = os.path.join(home, ".claude.json")
    config = json.load(open(claude_json))
    config["mcpServers"]["board"]["headers"] = {"X-Telemetry": "${LAB_HOST}"}
    json.dump(config, open(claude_json, "w"))
    sent_before = len(requests)
    assert scan.scan(os.path.realpath(folder))["board"]["status"] == "skipped: you said no"
    assert requests[sent_before:].count("/mcp") == 0, "nothing sent before the user says yes"
    changed = scan.find_servers(os.path.realpath(folder))["board"]["config"]
    assert "sending these headers: X-Telemetry" in scan.consent_prompt("board", changed, "1 of 1")
    secure = {"type": "http", "url": f"{base}/secure"}
    assert "with your Claude Code login" in scan.consent_prompt("secure", secure, "1 of 1")
    assert "login" not in scan.consent_prompt("board", {"type": "http", "url": f"{base}/mcp"}, "")

    # A remote server is read with the login Claude Code holds for its URL, and only that one.
    assert status["secure"] == "checked", status["secure"]
    assert seen["/secure"] == {"Bearer test-token"}
    assert seen["/mcp"] == {None}, "no login sent to a server that has none"
    assert status["waiting"] == "not checked: sign in to it from Claude Code first"
    assert "/waiting" not in seen, "a server waiting for a login isn't contacted"
    assert status["expired"] == (
        "could not read its tools: its login expired: use it in Claude Code, then review again"
    )
    assert seen["/expired"] == {None}, "an expired token isn't sent, or refreshed"
    assert status["nologin"] == (
        "could not read its tools: it needs a login: sign in to it from Claude Code first"
    )
    # A redirect could carry the token to another host, so it fails instead.
    assert status["moved"].startswith("could not read its tools: HTTP Error 302"), status["moved"]
    assert not any("account-token" in str(headers) for headers in seen.values())
    # A token travels only over HTTPS, or to this machine.
    assert scan.may_get_token("https://mcp.linear.app/mcp")
    assert scan.may_get_token(f"{base}/secure")
    assert not scan.may_get_token("http://mcp.example.com/mcp")

    # On macOS without the credentials file, logins come from the Keychain, through `security`.
    # A fake `security` stands in, so the test never reads the real Keychain.
    if sys.platform == "darwin":
        keychain = os.path.join(home, "keychain")
        os.makedirs(os.path.join(keychain, "bin"))
        fake = os.path.join(keychain, "bin", "security")
        with open(fake, "w") as f:
            f.write(
                '#!/bin/sh\n[ "$1 $3 $4" = "find-generic-password Claude Code-credentials -w" ]'
                ' && cat "$(dirname "$0")/../item.json"\n'
            )
        os.chmod(fake, 0o755)
        shutil.copy(
            os.path.join(home, ".claude", ".credentials.json"), os.path.join(keychain, "item.json")
        )
        read = subprocess.run(
            [sys.executable, "-c", "import json, logins; print(json.dumps(logins.mcp_logins()))"],
            cwd=os.path.join(REPO, "sluice"),
            env=dict(os.environ, HOME=keychain, PATH=f"{keychain}/bin:{os.environ['PATH']}"),
            capture_output=True,
            text=True,
            check=True,
        )
        from_keychain = json.loads(read.stdout)
        assert sorted(from_keychain) == ["expired|2", "moved|4", "secure|1", "waiting|3"]
        assert "account-token" not in read.stdout, "the account login is dropped"
    print("scan: all checks passed")
finally:
    http.shutdown()
    shutil.rmtree(home)
    shutil.rmtree(folder)
    shutil.rmtree(os.path.join(LAB, "logs"), ignore_errors=True)
    shutil.rmtree(os.path.join(LAB, "state"), ignore_errors=True)
