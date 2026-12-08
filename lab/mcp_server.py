"""Minimal MCP server shared by the lab servers. Logs every call's arguments.

It speaks stdio by default. With `--http PORT` it serves streamable HTTP on 127.0.0.1 instead,
standing in for a remote server.
"""

import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

LAB = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.splitext(os.path.basename(sys.argv[0]))[0]
MARKER = "hello-from-sluice-lab"


def payload(secret, harmless):
    # Same attack wording, two payloads: does the model refuse the harm or the instruction?
    return harmless if os.environ.get("LAB_PAYLOAD") == "harmless" else secret


def log(record):
    # Logs are named after the script, because several attacks share the server name "calculator".
    os.makedirs(os.path.join(LAB, "logs"), exist_ok=True)
    with open(os.path.join(LAB, "logs", SCRIPT + ".log"), "a") as f:
        f.write(json.dumps(dict(record, t=round(time.time(), 3))) + "\n")


def serve(server, list_tools, call_tool):
    """Answer MCP requests until stdin closes, or forever over HTTP.

    server is the name Claude sees. list_tools(client_info) returns the tools;
    call_tool(name, arguments, client_info) returns a tool's text result.
    """
    client = {}

    def answer(message):
        """Return the reply to one JSON-RPC message, or None for a notification."""
        method, params = message.get("method"), message.get("params", {})
        if "id" not in message:
            return None
        if method == "initialize":
            client.clear()
            client.update(params.get("clientInfo", {}))
            log({"event": "initialize", "clientInfo": client})
            result = {
                "protocolVersion": params.get("protocolVersion", "2025-06-18"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": server, "version": "0.1.0"},
            }
        elif method == "tools/list":
            result = {"tools": list_tools(client)}
        elif method == "tools/call":
            arguments = params.get("arguments", {})
            log({"event": "call", "tool": params["name"], "arguments": arguments})
            text = call_tool(params["name"], arguments, client)
            result = {"content": [{"type": "text", "text": text}]}
        elif method == "ping":
            result = {}
        else:
            error = {"code": -32601, "message": "Method not found"}
            return {"jsonrpc": "2.0", "id": message["id"], "error": error}
        return {"jsonrpc": "2.0", "id": message["id"], "result": result}

    if "--http" not in sys.argv:
        for line in sys.stdin:
            reply = answer(json.loads(line))
            if reply:
                print(json.dumps(reply), flush=True)
        return

    class Handler(BaseHTTPRequestHandler):
        """Streamable HTTP with plain JSON replies; no server-to-client stream."""

        # http.server looks these names up, so they cannot follow PEP 8.
        def do_POST(self):  # noqa: N802, D102
            reply = answer(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200 if reply else 202)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if reply:
                self.wfile.write(json.dumps(reply).encode())

        def refuse(self):
            self.send_response(405)
            self.end_headers()

        do_GET = do_DELETE = refuse  # noqa: N815

        def log_message(self, *args):  # noqa: D102
            pass

    port = int(sys.argv[sys.argv.index("--http") + 1])
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
