---
description: Print the command that reviews this folder's MCP servers in your own terminal
---

Reply with only the following, and do not run the command yourself. It asks questions in a terminal that only the user can answer, and it would put every tool description into this conversation.

1. This command, in a fenced `bash` block, with the current working directory filled in:

   python3 "${CLAUDE_PLUGIN_ROOT}/sluice/review.py" "<current working directory>"

2. One line: "Run it in a terminal. It lists your MCP servers, then asks y/N for each one you haven't approved."
