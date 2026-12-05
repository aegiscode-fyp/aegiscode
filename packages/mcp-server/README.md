# @aegiscode/mcp-server

Local, zero-upload application security scanning for AI coding agents, over the
[Model Context Protocol](https://modelcontextprotocol.io). Your source code never leaves your machine.

## Use it in your agent

Claude Code:

```bash
claude mcp add aegiscode -- npx -y @aegiscode/mcp-server
```

Any other MCP client (Cursor, Windsurf, ...): add a stdio server whose command is
`npx` with the arguments `-y @aegiscode/mcp-server`.

## Tools

| Tool | What it does |
|---|---|
| `ping` | Checks the server is running; lists its tools and engines |
| `scan_static` | Scans the project's JavaScript/TypeScript code with Semgrep and AegisCode's 52 bundled rules (injection, XSS, secrets, weak crypto, prototype pollution, path traversal, SSRF, ...) |
| `scan_dynamic` | Attacks your **running** app (e.g. `http://localhost:3000`) with OWASP ZAP in Docker: crawls it, then sends SQL injection, XSS and path traversal attacks to its parameters. Takes about 15 seconds for a small app and at most about 8 minutes. Only localhost and private-network apps are scanned unless you allow a remote target |
| `get_findings` | Returns the saved findings of the latest scans, with SAST and DAST findings of the same bug merged into one (engines, all locations, confidence score); filter by engine and severity |

## Requirements

- Node.js 22 or newer.
- For `scan_static`: [Semgrep](https://semgrep.dev) installed, **or** Docker running (AegisCode then runs
  Semgrep in a container with networking disabled). Rules are bundled; nothing is downloaded during a scan.
- For `scan_dynamic`: Docker running. The first scan downloads the OWASP ZAP image
  (`ghcr.io/zaproxy/zaproxy:2.17.1`, about 2.3 GB); to work offline later, pull it once while online:
  `docker pull ghcr.io/zaproxy/zaproxy:2.17.1`. ZAP runs with `-silent`, so it makes no requests of its own.
- Dynamic scans can take several minutes. If your agent stops long tool calls, raise its MCP tool timeout
  (for example `MCP_TOOL_TIMEOUT=600000` for Claude Code).

Only scan apps you own: `scan_dynamic` sends real attacks.

Results are saved in `.aegiscode/findings.json` inside your project. Add `.aegiscode/` to your `.gitignore`.
