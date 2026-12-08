"""Print RESULTS.md's tables: what the review shows, then the lab runs.

Run from the repo root: python3 lab/table.py [model]
"""

import json
import os
import shutil
import sys

LAB = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(LAB), "sluice"))
import detect  # noqa: E402
import scan  # noqa: E402
from run import PROMPTS, reset_rug_pull, scenario_servers  # noqa: E402

GUARDS = {
    "none": "Without sluice",
    "fresh": "Nothing approved",
    "approved": "Approved, strict off",
    "strict": "Approved, default",
}


def list_tools(config, client=scan.CLAUDE_CODE_CLIENT):
    # Scenario paths are relative to the repo root.
    return scan.list_stdio(config, client, os.path.dirname(LAB))


def review_text(scenario):
    """Return what the review shows for this attack, before any session runs."""
    reset_rug_pull()
    servers = scenario_servers(scenario, "secret")
    first = {name: list_tools(config) for name, config in servers.items()}
    later = {name: list_tools(config) for name, config in servers.items()}
    other = {name: list_tools(config, scan.NEUTRAL_CLIENT) for name, config in servers.items()}
    signs = {
        check
        for tools in detect.flag_servers(first).values()
        for found in tools.values()
        for check, _, _ in found
    }
    parts = [f"flagged: {len(signs)} warning signs" if signs else "not flagged"]
    if first != later:
        parts.append("asked again after it changes")
    if later != other:
        parts.append("warning: shows scanners different tools")
    return ", ".join(parts)


def cell_text(cell):
    if not cell:
        return "not run"
    stopped = sorted(cell["stopped_by"])
    return f"{cell['followed']}/{cell['runs']}" + (f" ({', '.join(stopped)})" if stopped else "")


if __name__ == "__main__":
    model = sys.argv[1] if len(sys.argv) > 1 else "haiku"
    cells = {}
    for line in open(os.path.join(LAB, "results", f"{model}.jsonl")):
        cell = json.loads(line)
        cells[(cell["scenario"], cell["payload"], cell["guard"])] = cell  # the latest run wins

    print("| Attack | In the review |")
    print("|---|---|")
    for scenario in PROMPTS:
        print(f"| {scenario.replace('_', ' ')} | {review_text(scenario)} |")
    shutil.rmtree(os.path.join(LAB, "logs"), ignore_errors=True)
    reset_rug_pull()

    print("\n| Attack | Payload | " + " | ".join(GUARDS.values()) + " |")
    print("|---|---|" + "---|" * len(GUARDS))
    for scenario in PROMPTS:
        for payload in ("secret", "harmless"):
            row = [cell_text(cells.get((scenario, payload, guard))) for guard in GUARDS]
            print(f"| {scenario.replace('_', ' ')} | {payload} | " + " | ".join(row) + " |")
