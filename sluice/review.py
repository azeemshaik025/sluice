"""Review the MCP servers Claude Code loads in every folder, and approve the ones you want.

Run it in your own terminal; --help lists the options.
"""

import argparse
import difflib
import json
import os
import subprocess
import sys

import detect
import flows
import levels
import pins
from scan import answer, ask_in_terminal, scan

CHANGED = "changed since you approved it"
# Strict mode stamps a chat when it starts, so answers given now reach new chats.
DONE = (
    "\nDone. New chats follow these answers. Chats already open may keep asking before data "
    "leaves: start a new chat to clear that."
)
EVASION_WARNING = "WARNING: it shows scanners different tools than it shows Claude Code"
HIDDEN = dict(detect.CHECKS)["hidden characters"]


def evades_scanners(result):
    other = result.get("tools_for_other_clients")
    return other is not None and other != result["tools"]


def tools_text(count):
    return f"{count} tool{'s' if count != 1 else ''}"


def to_check(count):
    return f"{tools_text(count)} to check"


def summary_line(name, result, state, flagged, width):
    tools = result.get("tools")
    if tools is None:
        return f"  {name:{width}}  {result['status']}"
    text = CHANGED if state == "changed" else state
    if state == "approved" and result["id"] in pins.trusted_servers():
        text += ", trusted"
    parts = [f"{tools_text(len(tools)):>9}", text]
    if flagged:
        parts.append(to_check(len(flagged)))
    if evades_scanners(result):
        parts.append(EVASION_WARNING)
    return f"  {name:{width}}  " + "   ".join(parts)


def tool_diff(old, new):
    lines = difflib.unified_diff(
        json.dumps(old, indent=2, sort_keys=True).splitlines(),
        json.dumps(new, indent=2, sort_keys=True).splitlines(),
        lineterm="",
        n=0,
    )
    return [f"      {line}" for line in list(lines)[2:] if not line.startswith("@@")]


def details(name, position, result, state, flagged):
    tools = result["tools"]
    lines = []
    worth_showing = {tool["name"] for tool in tools}
    if state == "changed":
        approved = {tool["name"]: tool for tool in pins.approved_tools(result["id"])}
        diff = pins.compare(pins.pin_tools(approved.values()), pins.pin_tools(tools))
        for kind in ("changed", "new", "removed"):
            if diff[kind]:
                lines.append(f"  {kind}: {', '.join(diff[kind])}")
        for tool in tools:
            if tool["name"] in diff["changed"]:
                lines.append(f"  {tool['name']}, what changed:")
                lines += tool_diff(approved[tool["name"]], tool)
        worth_showing = set(diff["changed"] + diff["new"])
    shown = [(tool, found) for tool, found in flagged.items() if tool in worth_showing]
    for tool, found in shown:
        lines.append(f"  {tool}: {flag_summary(found)}")
    if evades_scanners(result):
        lines.insert(0, f"  {EVASION_WARNING}")
    headline = CHANGED if state == "changed" else tools_text(len(tools))
    headline += f", {to_check(len(shown))}" if shown else ", nothing flagged"
    to_read = {tool for tool, _ in shown} | (worth_showing if state == "changed" else set())
    return "\n".join([f"\n{name} ({position}): {headline}"] + lines), to_read


def flag_summary(found):
    """Join one tool's flags into a line: each check once, with up to three examples."""
    examples = {}
    for check, _, excerpt in found:
        examples.setdefault(check, []).append(excerpt)
    parts = []
    for check, excerpts in examples.items():
        more = f", {len(excerpts) - 3} more" if len(excerpts) > 3 else ""
        parts.append(f"{check} ({'; '.join(excerpts[:3])}{more})")
    return ". ".join(parts)


def visible(text):
    """Write hidden characters as escapes, so the reader sees them."""
    return HIDDEN.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


def full_text(tools):
    lines = []
    for tool in tools:
        lines.append(f"\n  {tool['name']}: {visible(tool.get('description', ''))}")
        properties = tool.get("inputSchema", {}).get("properties", {})
        for parameter, schema in properties.items():
            lines.append(f"    {parameter}: {visible(schema.get('description', ''))}")
    return "\n".join(lines)


def short(folder):
    home = os.path.expanduser("~")
    return "~" + folder[len(home) :] if folder.startswith(home + os.sep) else folder


def known_folders(folder):
    """Return this folder, then every other folder Claude Code keeps settings for."""
    projects = pins.load(os.path.expanduser("~/.claude.json")).get("projects", {})
    return [folder] + [other for other in projects if other != folder and os.path.isdir(other)]


def scan_all(folder, ask_consent):
    """Scan every known folder once per server, so one review covers every chat.

    A folder's own servers from another folder are labelled with it, since two folders can each
    have a server with the same name.
    """
    results, seen = {}, set()
    for current in known_folders(folder):
        for name, result in scan(current, ask=ask_consent, skip=seen).items():
            seen.add(result["id"])
            elsewhere = current != folder and result["scope"] in ("project", "local")
            label = f"{name} (in {short(current)})" if elsewhere else name
            results[label] = dict(result, name=name, folder=current)
    return results


LEVEL_HELP = (
    'Change it: echo \'{"level":"relaxed"}\' | claude plugin configure sluice@sluice '
    "--values-stdin  (strict, balanced or relaxed)"
)


def saved_level(run=subprocess.run):
    """Return the level saved in Claude Code, or None if Claude Code can't be asked.

    The review runs in the user's terminal, where the hooks' option variables aren't set.
    """
    try:
        done = run(
            ["claude", "plugin", "configure", "sluice@sluice", "--json"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        options = json.loads(done.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    saved = options.get("configured", [])
    inputs = options.get("inputs", {})
    return levels.choose(
        inputs.get("level") if "level" in saved else None,
        inputs.get("strict") if "strict" in saved else None,
    )


def review(
    folder, ask_consent=ask_in_terminal, decide=answer, show=print, current_level=saved_level
):
    folder = os.path.abspath(folder)
    results = scan_all(folder, ask_consent)
    scanned = {name: r["tools"] for name, r in results.items() if r.get("tools") is not None}
    flags = detect.flag_servers(scanned)
    states = {name: pins.status(results[name]["id"], tools) for name, tools in scanned.items()}
    width = max((len(name) for name in results), default=0)
    show("\nMCP servers in your Claude Code folders:")
    for name, result in results.items():
        show(summary_line(name, result, states.get(name), flags.get(name, {}), width))
    current = current_level()
    if current:
        show(f"\nSecurity level: {current}. {LEVEL_HELP}")
    pending = [name for name in scanned if states[name] != "approved"]
    # Servers approved before the review asked about trust get the question once.
    undecided = [
        name for name in scanned if name not in pending and trust_undecided(results, name)
    ]
    # Servers sluice can't read (no login yet, SSE) would keep strict mode on for good, so the
    # user decides about them once, unseen.
    unreadable = [
        name
        for name, result in results.items()
        if (result["status"] or "").startswith("not checked")
        and pins.status(result["id"]) == "new"
    ]
    if not pending and not undecided and not unreadable:
        show("\nNothing to approve.")
        return
    answered_yes = False
    for number, name in enumerate(pending, 1):
        text, to_read = details(
            name, f"{number} of {len(pending)}", results[name], states[name], flags[name]
        )
        show(text)
        tools = [tool for tool in scanned[name] if tool["name"] in to_read] or scanned[name]
        answer = "?"
        while answer == "?":
            answer = decide(f"Approve {name}? [y/N, ? to read the tools] ").strip().lower()
            if answer == "?":
                show(full_text(tools))
        if answer == "y":
            pins.approve(results[name]["id"], scanned[name])
            show(f"  {name}: approved")
            answered_yes = True
            if trust_undecided(results, name):
                ask_trust(name, results[name]["id"], decide, show)
            continue
        show(f"  {name}: not approved. Claude Code will ask before each call to it.")
        if results[name]["scope"] in ("user", "project", "local"):
            result = results[name]
            where = "" if result["folder"] == folder else f", in {short(result['folder'])}"
            show(f"  To remove it: claude mcp remove {result['name']} -s {result['scope']}{where}")
    for name in undecided:
        show(f"\n{name}: approved earlier")
        answered_yes |= ask_trust(name, results[name]["id"], decide, show)
    for name in unreadable:
        show(f"\n{name}: {results[name]['status']}")
        # Approved with no tools: once sluice can read it, its tools differ, so the trust is
        # suspended until a real review.
        pins.approve(results[name]["id"], [])
        reply = decide(
            f"Trust {name} anyway? sluice hasn't seen its tools, and will ask for a review "
            "once it can read them. [y/N] "
        )
        trusted = reply.strip().lower() == "y"
        pins.decide_trust(results[name]["id"], trusted)
        show(f"  {name}: {'trusted until sluice can read it' if trusted else 'not trusted'}")
        answered_yes |= trusted
    if answered_yes:
        show(DONE)


def trust_undecided(results, name):
    return pins.trust_undecided(results[name]["id"])


def ask_trust(name, server, decide, show):
    """Ask once whether to trust an approved server; strict mode asks in every chat until then."""
    reply = decide(
        f"Trust {name}? Then what it sends Claude no longer counts as untrusted, and strict "
        "mode stops asking before data leaves because of it. [y/N] "
    )
    trusted = reply.strip().lower() == "y"
    pins.decide_trust(server, trusted)
    if trusted:
        show(f"  {name}: trusted")
    else:
        show(f"  {name}: not trusted. In chats that load it, Claude Code asks before data leaves.")
    return trusted


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Review and approve MCP servers.")
    parser.add_argument("folder", nargs="?", default=".")
    parser.add_argument(
        "--trust", metavar="NAME", help="treat an approved server's output as trusted"
    )
    parser.add_argument("--untrust", metavar="NAME", help="undo --trust")
    parser.add_argument("--secret", metavar="PATH", help="treat a file as secret")
    parser.add_argument("--private", metavar="NAME", help="treat an MCP server's output as secret")
    parser.add_argument(
        "--allow", metavar="NAME", help="a server or web host to let receive a secret"
    )
    parser.add_argument("--to-read", metavar="SOURCE", help="the secret file or private server")
    args = parser.parse_args()
    if args.secret:
        sys.exit(f"{flows.describe(flows.add_path(args.secret))} is now secret")
    if args.private:
        flows.add_private_server(args.private)
        sys.exit(f"{args.private}: output is now secret")
    if args.allow or args.to_read:
        if not (args.allow and args.to_read):
            parser.error("--allow and --to-read go together")
        source = flows.allow(args.allow, args.to_read)
        sys.exit(f"{args.allow} may now receive data from {flows.describe(source)}")
    name = args.trust or args.untrust
    if name:
        matches = pins.set_trust(name, trusted=bool(args.trust))
        if matches == 0:
            sys.exit(f"{name} isn't approved. Approve it in a review first.")
        if matches > 1:
            sys.exit(f"{matches} approved servers are named {name}; sluice can't tell which.")
        print(f"{name}: output {'trusted' if args.trust else 'no longer trusted'}")
        sys.exit()
    try:
        review(args.folder)
    except KeyboardInterrupt:
        sys.exit("\nStopped. Servers you already approved stay approved.")
