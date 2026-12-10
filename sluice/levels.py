"""The security level the user picked: strict, balanced or relaxed.

Hooks read it at every call, so changing it reaches open chats once they reload the plugin.
"""

import os

LEVELS = ("strict", "balanced", "relaxed")


def choose(level_value, strict_value):
    """Return the level from the saved option values; None means the option isn't saved."""
    chosen = str(level_value or "").strip().lower()
    if chosen:
        # A typo makes sluice ask more, which the user notices, rather than less.
        return chosen if chosen in LEVELS else "strict"
    # Before 0.2.0 the option was a strict on/off switch.
    if str(strict_value).strip().lower() in ("false", "0"):
        return "relaxed"
    return "balanced"


def level():
    # Claude Code exports an option only once it is saved.
    return choose(
        os.environ.get("CLAUDE_PLUGIN_OPTION_LEVEL"),
        os.environ.get("CLAUDE_PLUGIN_OPTION_STRICT"),
    )
