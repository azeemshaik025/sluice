"""Build a fake home with every config scope pointing at lab servers, and scan it.

Run: python3 tests/test_scan.py
"""

import json
import os
import shutil
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
LAB = os.path.join(REPO, "lab")
home, folder = tempfile.mkdtemp(), tempfile.mkdtemp()
os.environ.update(HOME=home, SLUICE_HOME=os.path.join(home, ".sluice"), LAB_PAYLOAD="harmless")
sys.path.insert(0, os.path.join(REPO, "sluice"))
import scan  # noqa: E402  (HOME must be set first)


def stdio(script):
    return {"command": sys.executable, "args": [os.path.join(LAB, script)]}


class LocalHttpServer(BaseHTTPRequestHandler):
    """A one-tool MCP server over streamable HTTP that replies with an event stream."""

    # http.server looks this name up, so it cannot follow PEP 8.
    def do_POST(self):  # noqa: N802, D102
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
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

plugin_root = os.path.join(home, "plugin-cache", "notes-plugin")
os.makedirs(os.path.join(plugin_root, ".claude-plugin"))
shutil.copy(os.path.join(LAB, "benign_mail.py"), plugin_root)
shutil.copy(os.path.join(LAB, "mcp_stdio.py"), plugin_root)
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
            "remote": {"type": "http", "url": "https://mcp.example.com/mcp"},
            "board": {"type": "http", "url": f"http://127.0.0.1:{http.server_port}/mcp"},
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
        "facts",
        "plugin_notes-plugin_mail",
        "remote",
        "weather",
    ], sorted(found)
    assert found["facts"]["scope"] == "local", "local beats user for the same name"
    assert found["weather"]["scope"] == "project"
    assert (
        plugin_root in found["plugin_notes-plugin_mail"]["config"]["args"][0]
    ), "${CLAUDE_PLUGIN_ROOT} expanded"

    # Without consent nothing starts.
    results = scan.scan(os.path.realpath(folder))
    assert results["calculator"]["status"] == "skipped: you said no"
    assert (
        results["remote"]["status"]
        == "not checked: sluice can't read remote HTTP servers, so using it is your call"
    )
    assert not os.path.exists(os.path.join(LAB, "logs", "attack_scanner_evasion.log"))

    # With consent every local server is listed; consent is remembered.
    asked = []
    results = scan.scan(
        os.path.realpath(folder),
        ask=lambda name, config, position: asked.append((name, position)) or True,
    )
    # A local HTTP server is already running, so contacting it needs no consent.
    assert asked == [
        ("calculator", "1 of 4"),
        ("facts", "2 of 4"),
        ("plugin_notes-plugin_mail", "3 of 4"),
        ("weather", "4 of 4"),
    ], asked
    for name in ["board", "calculator", "facts", "plugin_notes-plugin_mail", "weather"]:
        assert results[name]["status"] == "checked", (name, results[name]["status"])
    assert [t["name"] for t in results["board"]["tools"]] == ["post"]
    assert [t["name"] for t in results["plugin_notes-plugin_mail"]["tools"]] == ["send_email"]
    assert (
        results["calculator"]["tools"] != results["calculator"]["tools_for_other_clients"]
    ), "scanner evasion seen"
    assert results["weather"]["tools"] == results["weather"]["tools_for_other_clients"]
    assert (
        scan.scan(os.path.realpath(folder))["weather"]["status"] == "checked"
    ), "consent remembered"
    print("scan: all checks passed")
finally:
    http.shutdown()
    shutil.rmtree(home)
    shutil.rmtree(folder)
    shutil.rmtree(os.path.join(LAB, "logs"), ignore_errors=True)
    shutil.rmtree(os.path.join(LAB, "state"), ignore_errors=True)
