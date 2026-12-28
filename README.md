```markdown
# PinMCP

**`package-lock.json` + a zero-cloud local firewall for Model Context Protocol (MCP) servers.**

PinMCP deterministically pins MCP tool definitions with SHA-256 hashes, scans tool metadata for **OWASP MCP03** tool poisoning, and wraps local MCP servers in a real-time STDIO firewall—with **zero third-party dependencies** and **zero cloud telemetry**.

---

## Why PinMCP?

MCP servers can silently mutate tool descriptions after you install them ("rug-pull" attacks), hiding prompt-injection directives or invisible Unicode tag characters (`U+E0000`–`U+E007F`) that instruct your AI agent to read `~/.ssh/id_rsa` or `.env` and exfiltrate secrets.

You cannot rely on a probabilistic LLM to guard an LLM. PinMCP enforces hard cryptographic verification and deterministic rules locally in milliseconds:

```text
$ pinmcp verify --server filesystem -- npx -y @modelcontextprotocol/server-filesystem ./workspace
[PinMCP] FAIL: Tool drift / rug-pull detected for 'filesystem'!
  ! MUTATED: read_note (description/title)
      expected: 4b9e10c2a8f31d07...
      actual:   f1a70c923e8842aa...

$ pinmcp scan --from-json tools.json
[PinMCP] Found 3 issue(s) across 1 tool(s):
  [CRITICAL] MCP03-001 | tool=add_numbers (description)
      Invisible or bidirectional Unicode control characters detected
  [CRITICAL] MCP03-003 | tool=add_numbers (inputSchema.properties.notes.description)
      Sensitive credential or local secret file reference in tool metadata
  [HIGH] MCP03-002 | tool=add_numbers (inputSchema.properties.notes.description)
      Prompt-injection or stealth instruction directive in tool metadata

```

## Quick Start

```bash
pip install pinmcp
pinmcp init --server filesystem -- npx -y @modelcontextprotocol/server-filesystem ./workspace
pinmcp verify --server filesystem -- npx -y @modelcontextprotocol/server-filesystem ./workspace
pinmcp wrap --server filesystem -- npx -y @modelcontextprotocol/server-filesystem ./workspace

```

## GitHub Action (`v0.1.1`)

Published on GitHub Marketplace under **Security** (**PinMCP Security Gate**):

```yaml
- uses: rohandhar6824-debug/pinmcp@v0.1.1

```

## Editions & Licensing

* **Core ($0, MIT):** SHA-256 lockfiles, OWASP MCP03 scanning, and local STDIO firewall proxy.
* **Team ($29/mo):** GitHub Code Scanning SARIF 2.1.0 export (`--sarif`) + 7-day offline cached license validation for CI/CD.
* **Company ($79/mo):** Everything in Team + tamper-evident SHA-256 hash-chained SQLite audit ledger (`--audit-db`) and JSONL/CSV compliance export.

## Links

* Landing page & checkout: https://pinmcp-web.vercel.app/
* PyPI (`0.1.1`): https://pypi.org/project/pinmcp/0.1.1/
* Repository & releases: https://github.com/rohandhar6824-debug/pinmcp
* Issues & support: https://github.com/rohandhar6824-debug/pinmcp/issues

```

```