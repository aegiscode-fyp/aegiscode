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
| `scan_static` | Scans the project's JavaScript/TypeScript code with Semgrep and AegisCode's 65 bundled rules (injection, XSS, secrets, weak crypto, prototype pollution, path traversal, SSRF, ...) |
| `scan_dynamic` | Attacks your **running** app (e.g. `http://localhost:3000`) with OWASP ZAP in Docker: crawls it and the GET routes found in your code, then sends SQL injection, XSS (reflected, stored, DOM), path traversal, OS command injection, code and template injection, and open redirect attacks to its parameters and URL paths. Takes up to about 5 minutes of attacks, at most about 8 minutes in all. Only localhost and private-network apps are scanned unless you allow a remote target |
| `get_findings` | Returns the saved findings of the latest scans, with SAST and DAST findings of the same bug merged into one (engines, all locations, confidence score); filter by engine and severity |
| `preview_upload` | Shows the exact anonymized data that would be sent to your AegisCode dashboard. Sends nothing |
| `upload_findings` | Sends that previewed data to the dashboard, after you approve it |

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

## Sending results to the dashboard (optional)

Nothing leaves your computer unless you ask for it. To send results to your team's AegisCode dashboard,
give the server these environment variables (in your agent's MCP server config):

| Variable | Value |
|---|---|
| `AEGISCODE_URL` | The dashboard address, e.g. `https://dashboard.example.com` (`http://` only for `localhost`) |
| `AEGISCODE_API_KEY` | The project's API key from the dashboard (`aegis_...`). In CI, keep it in a secret |
| `AEGISCODE_PATH_KEY` | Recommended: a shared secret (16+ characters) for the hashed page names and, in strict mode, file paths. Use the same value everywhere you upload from (CI secret). Without it a random key is kept in `.aegiscode/path-key` |
| `AEGISCODE_COMMIT` | Optional: the full git commit id of the scanned code (CI uses `GITHUB_SHA` automatically) |

Then ask the agent to preview the upload. For each finding only this is sent: a fingerprint (a hash), the
vulnerability type, severity, reporting engines, confidence, CWE, OWASP category, rule ids and the
project-relative file and line (a keyed hash of the path in strict mode); for findings of a dynamic scan, a
keyed hash of the attacked page and parameter, so the dashboard can tell pages apart without seeing their
names; plus when and how long each engine ran. Code, messages, secrets, query strings, page names and
absolute paths are never sent.

- `upload_findings` only sends a payload you have previewed.
- A scan of one folder is sent as a *partial* scan: the dashboard adds its findings but marks nothing fixed.
- Sending the same results twice stores them once.
- If the upload fails, your local results are kept.
