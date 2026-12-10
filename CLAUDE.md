# sluice

Python 3.9, standard library only. Code follows [PEP 8](https://peps.python.org/pep-0008/), docstrings follow [PEP 257](https://peps.python.org/pep-0257/), and `pyproject.toml` holds the lint rules.

- Name things for what they are on first write: verbs for functions that act, nouns for values, no names that shadow environment variables or builtins.
- Source files are ASCII. Write invisible characters as escapes (`"\u200b"`).
- Markdown stays short and plain: a reader should get it in one pass.
- Before calling work done: `python3 tests/test_<name>.py` for each test file, then `uvx ruff@0.8.6 format . && uvx ruff@0.8.6 check .`

## Layout

- `sluice/` is the plugin's code. Each module's docstring says what it owns. `gate.py` and `startup.py` are the hook entry points.
- `hooks/hooks.json` says which hook sees which tools. `commands/review.md` is `/sluice:review`.
- `.claude-plugin/plugin.json` holds the version and the one user setting, the security level.
- `lab/` holds MCP servers that attack Claude Code on purpose. `lab/README.md` says how to run them and `lab/RESULTS.md` records what sluice caught.
- What the user approved lives in `~/.sluice`, outside the repo.
- The installed plugin comes from GitHub, so an edit here is not live in Claude Code. To try the working tree: `claude --plugin-dir .`
