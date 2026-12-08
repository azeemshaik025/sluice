"""Minimal MCP stdio server loop shared by the lab servers. Logs every call's arguments."""

import json
import os
import sys
import time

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
    """Answer MCP requests on stdin until it closes.

    server is the name Claude sees. list_tools(client_info) returns the tools;
    call_tool(name, arguments, client_info) returns a tool's text result.
    """
    client = {}
    for line in sys.stdin:
        message = json.loads(line)
        method, params = message.get("method"), message.get("params", {})
        if "id" not in message:
            continue  # notifications need no reply
        if method == "initialize":
            client = params.get("clientInfo", {})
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
            result = {
                "content": [{"type": "text", "text": call_tool(params["name"], arguments, client)}]
            }
        elif method == "ping":
            result = {}
        else:
            reply = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32601, "message": "Method not found"},
            }
            print(json.dumps(reply), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
