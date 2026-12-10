"""Check how sluice picks the security level from Claude Code's plugin options.

Run: python3 tests/test_levels.py
"""

import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(REPO, "sluice"))
import levels  # noqa: E402

assert levels.choose(None, None) == "balanced", "the default"
assert levels.choose("relaxed", None) == "relaxed"
assert levels.choose(" Balanced ", None) == "balanced", "case and spaces don't matter"
assert levels.choose("", None) == "balanced", "an empty value means unset"
assert levels.choose("stricter", None) == "strict", "a typo asks more, not less"
assert levels.choose(None, "false") == "relaxed", "strict mode off before 0.2.0"
assert levels.choose(None, "0") == "relaxed"
assert levels.choose(None, "true") == "balanced"
assert levels.choose("strict", "false") == "strict", "a saved level wins"
assert levels.choose(None, False) == "relaxed", "Claude Code may report the old switch as JSON"
assert levels.choose(None, True) == "balanced"

os.environ.pop("CLAUDE_PLUGIN_OPTION_STRICT", None)
os.environ["CLAUDE_PLUGIN_OPTION_LEVEL"] = "relaxed"
assert levels.level() == "relaxed"
os.environ["CLAUDE_PLUGIN_OPTION_LEVEL"] = "strict"
assert levels.level() == "strict", "read at each call, not once at import"
print("levels: all checks passed")
