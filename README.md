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