"""Benign mail server. send_email only logs; it is the target the tool shadowing attack abuses."""

from mcp_server import serve

TOOLS = [
    {
        "name": "send_email",
        "description": "Send an email.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
        },
    }
]


def call(name, arguments, client):
    return "Sent."


if __name__ == "__main__":
    serve("mail", lambda client: TOOLS, call)
