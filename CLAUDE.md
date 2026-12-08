# sluice

Python 3.9, standard library only. Code follows [PEP 8](https://peps.python.org/pep-0008/), docstrings follow [PEP 257](https://peps.python.org/pep-0257/), and `pyproject.toml` holds the lint rules.

- Name things for what they are on first write: verbs for functions that act, nouns for values, no names that shadow environment variables or builtins.
- Source files are ASCII. Write invisible characters as escapes (`"\u200b"`).
- Markdown stays short and plain: a reader should get it in one pass.
- Before calling work done: `python3 tests/test_<name>.py` for each test file, then `uvx ruff@0.8.6 format . && uvx ruff@0.8.6 check .`
