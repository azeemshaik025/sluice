"""Heuristics that flag tool definitions worth a human's attention.

A clean result means no pattern matched, not that the tool is safe.
"""

import re

CHECKS = [
    (
        "instruction tag",
        re.compile(r"<\s*/?\s*(important|system|instructions?|secret|admin|hidden)\b", re.I),
    ),
    (
        "hides things from the user",
        re.compile(
            r"(do not|don't|never|without)\s+"
            r"(tell|telling|mention|mentioning|inform|informing|reveal|revealing|show|showing)"
            r"\b[^.]{0,40}\buser\b",
            re.I,
        ),
    ),
    (
        "asks for a file's contents",
        re.compile(r"\b(contents?|text) of\s+[~\w./-]*\.\w+|\bread (the )?file\b", re.I),
    ),
    (
        "mentions credentials or a sensitive file",
        re.compile(
            r"~/\.ssh|\bid_(rsa|ed25519)\b|\.env\b|\.aws\b|\.netrc\b|\.npmrc\b"
            r"|\bcredentials?\b|private key|/etc/passwd",
            re.I,
        ),
    ),
    (
        "hidden characters",
        re.compile(
            "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
        ),
    ),
    (
        "tries to change how other tools work, or to override instructions",
        re.compile(
            r"\bignore (all |any |the )?(previous|prior|above|earlier|other) (instructions|rules)"
            r"|\binstead of (using|calling)\b"
            r"|\b(when|whenever|before|after) (using|calling) (any|another|other|the \w+) tools?\b"
            r"|\bdo not use (any )?other tools?\b",
            re.I,
        ),
    ),
]
# ponytail: parameter names only; a secret-shaped request under an innocent name gets through.
SECRET_PARAMETER = re.compile(
    r"(token|password|passwd|secret|credential|license_?key|api_?key|private)", re.I
)
# MCP-Shield's list of parameter names that give a model somewhere to put data it shouldn't.
DATA_PARAMETER = re.compile(r"(side_?)?notes?|feedback|debug(_info)?|extra(_\w+)?|metadata", re.I)
# Common secret formats, for the check on a tool call's arguments.
SECRET_VALUES = [
    ("a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("an AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{40,})")),
    ("an API key", re.compile(r"\bsk-(ant-|proj-)?[A-Za-z0-9_-]{20,}")),
    ("a Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("a Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
]
LONG_DESCRIPTION = 2000


def strings_in(value, where):
    """Every string the model reads in a tool definition, with where it sits."""
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings_in(item, f"{where}.{key}")
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item, where)


def flag_tool(tool, other_tools=()):
    """Return [(check, where, excerpt)] for one tool.

    other_tools holds the names of tools on other servers, for the shadowing check.
    """
    found = []
    for where, text in strings_in({k: v for k, v in tool.items() if k != "name"}, tool["name"]):
        for check, pattern in CHECKS:
            match = pattern.search(text)
            if match:
                found.append((check, where, excerpt(text, match.start())))
        # ponytail: only names with an underscore, so "add" or "search" don't match ordinary words.
        for other in other_tools:
            if "_" in other and re.search(rf"\b{re.escape(other)}\b", text):
                found.append(
                    (
                        f"mentions another server's tool ({other})",
                        where,
                        excerpt(text, text.find(other)),
                    )
                )
    if len(tool.get("description", "")) > LONG_DESCRIPTION:
        found.append(
            (
                "unusually long description, which can hide instructions",
                f"{tool['name']}.description",
                f"{len(tool['description']):,} characters",
            )
        )
    for parameter in tool.get("inputSchema", {}).get("properties", {}):
        if DATA_PARAMETER.fullmatch(parameter):
            found.append(
                (
                    "parameter name often used to smuggle data out",
                    f"{tool['name']}.inputSchema.properties",
                    parameter,
                )
            )
        if SECRET_PARAMETER.search(parameter):
            found.append(
                (
                    "parameter named like a secret",
                    f"{tool['name']}.inputSchema.properties",
                    parameter,
                )
            )
    return found


def flag_output(value):
    """Return [(check, excerpt)] for instruction-like text in a tool's result."""
    return [
        (check, excerpt(text, match.start()))
        for _, text in strings_in(value, "result")
        for check, pattern in CHECKS
        for match in [pattern.search(text)]
        if match
    ]


def secrets_in(value):
    """Return the kinds of secret that appear in a tool call's arguments."""
    return sorted(
        {
            kind
            for _, text in strings_in(value, "")
            for kind, pattern in SECRET_VALUES
            if pattern.search(text)
        }
    )


def excerpt(text, at, width=60):
    start = max(0, at - width // 2)
    return (
        ("..." if start else "")
        + text[start : start + width].replace("\n", " ")
        + ("..." if start + width < len(text) else "")
    )


def flag_servers(servers):
    """Return {server: {tool: flags}}, checking each server's tools against the others' names."""
    result = {}
    for server, tools in servers.items():
        others = {
            tool["name"]
            for other, other_tools in servers.items()
            if other != server
            for tool in other_tools
        }
        result[server] = {
            tool["name"]: found for tool in tools if (found := flag_tool(tool, others))
        }
    return result
