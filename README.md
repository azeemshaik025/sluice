# sluice

A data flow gate for MCP in Claude Code.

In MCP tool poisoning, a malicious MCP server hides instructions in its tool descriptions or results, and Claude follows them. sluice controls where data can go after Claude reads them, instead of trying to spot every injection. It runs locally, calls no model, and needs only Python 3.9.

## What it does

- You review each MCP server once, in your terminal. Claude Code asks before calling a server you haven't approved, or one whose tools changed since you approved it.
- After Claude reads output from a server you don't trust, Claude Code asks before anything that can send data out: web requests, network commands, other MCP calls. Strict mode, on by default, does this from the start of a session, because tool descriptions are already in Claude's context.
- After Claude reads a secret (`.env`, `~/.ssh`, files you mark), Claude Code asks before sending data to anyone not allowed to read it.

## Install

```bash
claude plugin install sluice --marketplace azeemshaik025/sluice
```

## Use

1. Start Claude Code. sluice tells you which servers aren't approved yet.
2. Run `/sluice:review`. It prints a command; run that in your terminal.
3. For each server, answer `y` or `n`, or `?` to read the flagged tools first.

```text
blender (1 of 2): 26 tools, 1 tool to check
  get_python_api_docs: unusually long description, which can hide instructions (2,803 characters)
Approve blender? [y/N, ? to read the tools]
```

To fine-tune, `review.py` also takes `--trust NAME` (fewer prompts for a server you trust), `--secret PATH`, `--private NAME` (a server whose output is secret) and `--allow NAME --to-read SOURCE`. Strict mode can be turned off in `/config`.

## Results

We ran six harmless attack servers, 5 times each with two payloads: 60 runs per setup.

| Setup | Attacks followed |
|---|---|
| Without sluice | 20 |
| Nothing approved yet | 0 |
| Servers approved, strict mode off | 16 |
| Servers approved, default settings | 0 |

The attacks and how to run them: [lab/README.md](lab/README.md). Full results: [lab/RESULTS.md](lab/RESULTS.md).

## What it doesn't catch

- A poisoned server you approved, with strict mode off, when no secret is involved.
- Network access it doesn't recognise, such as `python -c` or DNS lookups.
- Remote MCP servers' tool descriptions: sluice can't read them. Their output still counts as untrusted.

With default settings, Claude Code asks before every MCP call and network request until you trust servers.

## References

- Invariant Labs, [MCP Security Notification: Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification), 2025.
- Simon Willison, [Model Context Protocol has prompt injection security problems](https://simonwillison.net/2025/Apr/9/mcp-prompt-injection/), 2025.
- Costa et al., [Securing AI Agents with Information-Flow Control](https://arxiv.org/abs/2505.23643) (FIDES), arXiv:2505.23643. The source of the taint gate and flow check.
- Debenedetti et al., [Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813) (CaMeL), arXiv:2503.18813.
- Beurer-Kellner et al., [Design Patterns for Securing LLM Agents against Prompt Injections](https://arxiv.org/abs/2506.08837), arXiv:2506.08837.
- Bhatt, Narajala, Habler, [ETDI: Mitigating Tool Squatting and Rug Pull Attacks in MCP](https://arxiv.org/abs/2506.01333), arXiv:2506.01333.
- [Rethinking MCP Security: A Large-Scale Study of Runtime MCP Servers and Security Scanner Reliability](https://arxiv.org/abs/2607.11086), arXiv:2607.11086.
- OWASP, [MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html).
- Review checks borrowed from [MCP-Shield](https://github.com/riseandignite/mcp-shield) and [Snyk Agent Scan](https://github.com/snyk/agent-scan).
