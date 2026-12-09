<div align="center">

# 🛡️ AegisCode

### Zero-upload application security for JavaScript & TypeScript, built for AI coding agents

**Your source code never leaves your machine.**
AegisCode scans locally with SAST and DAST, merges what both engines find, and hands AI agents
structured findings over the Model Context Protocol. Only anonymized metadata reaches your team's dashboard,
and only when you approve it.

[![CI](https://img.shields.io/github/actions/workflow/status/aegiscode-fyp/aegiscode/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white)](https://github.com/aegiscode-fyp/aegiscode/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/aegiscode-fyp/aegiscode?label=release&logo=github)](https://github.com/aegiscode-fyp/aegiscode/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/node-%3E%3D22-339933?logo=nodedotjs&logoColor=white)](https://nodejs.org)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org)
[![MCP](https://img.shields.io/badge/MCP-server-8A2BE2)](https://modelcontextprotocol.io)

[![SAST rules](https://img.shields.io/badge/SAST%20rules-65-success)](packages/engine-sast/rules/javascript)
[![Vulnerability classes](https://img.shields.io/badge/vulnerability%20classes-12-success)](#-what-it-finds)
[![Tests](https://img.shields.io/badge/tests-261%20passing-success)](#-development)
[![Zero upload](https://img.shields.io/badge/source%20code%20uploaded-never-critical)](#-zero-upload-by-design)

[**Quick start**](#-quick-start) · [**Install in your project**](#-add-it-to-your-project-team-setup) · [**Tools**](#-mcp-tools) · [**Architecture**](#-architecture) · [**Zero upload**](#-zero-upload-by-design) · [**Roadmap**](#-roadmap) · [**Dashboard repo**](https://github.com/aegiscode-fyp/aegiscode-platform)

</div>

---

## ✨ Why AegisCode?

<table>
<tr>
<td width="33%" valign="top">

### 🔒 Zero upload
Semgrep runs in Docker with `--network none`, and ZAP runs with `-silent`. Findings are anonymized by an
allow-list before anything is sent, and you preview the exact payload first.

</td>
<td width="33%" valign="top">

### 🤖 Agent-native
Six MCP tools let Claude Code, Cursor or Windsurf scan, triage and fix code in a conversation, with
structured JSON results instead of console noise.

</td>
<td width="33%" valign="top">

### 🔗 Correlated results
When SAST finds a bug in the code and DAST exploits it on a running app, you get **one** finding with
both locations and a higher confidence score.

</td>
</tr>
</table>

---

## 🚀 Quick start

> [!NOTE]
> The npm package `@aegiscode/mcp-server` is coming soon. Until then, install the same package from the
> [GitHub release](https://github.com/aegiscode-fyp/aegiscode/releases/latest).

**Requirements:** Node.js 22+, and Docker (for DAST, and for SAST if Semgrep is not installed locally).

<details open>
<summary><b>Claude Code</b></summary>

```bash
claude mcp add aegiscode -- npx -y https://github.com/aegiscode-fyp/aegiscode/releases/download/mcp-server-v0.1.0/aegiscode-mcp-server-0.1.0.tgz
```

</details>

<details>
<summary><b>Cursor, Windsurf and other MCP clients</b></summary>

Add a **stdio** MCP server:

```json
{
  "mcpServers": {
    "aegiscode": {
      "command": "npx",
      "args": [
        "-y",
        "https://github.com/aegiscode-fyp/aegiscode/releases/download/mcp-server-v0.1.0/aegiscode-mcp-server-0.1.0.tgz"
      ]
    }
  }
}
```

</details>

<details>
<summary><b>Optional: send results to your team's dashboard</b></summary>

Add these environment variables to the server's config. Nothing is uploaded unless you preview the
payload and approve it.

| Variable | Purpose |
|---|---|
| `AEGISCODE_URL` | Dashboard address (`https://...`; `http://` only for `localhost`) |
| `AEGISCODE_API_KEY` | The project's write-only API key (`aegis_...`) |
| `AEGISCODE_PATH_KEY` | Shared secret for the keyed hashes of pages (and file paths in strict mode) |

</details>

Then just talk to your agent:

```text
You:    Scan this project for security issues.
Agent:  ▸ scan_static
        Found 4 security issue(s) (1 critical, 3 high) in 1 file(s) (3.7s):
        - [critical] sql-injection at target-app.mjs:58 - User input from the request reaches a SQL query.
        - [high] xss at target-app.mjs:70 - User input from the request is sent back in the response body.
        ...
You:    The app is running on localhost:3100. Attack it too, then show me what is confirmed.
Agent:  ▸ scan_dynamic  ▸ get_findings
        7 finding(s) after merging duplicates across engines (10 engine finding(s) stored):
        - [critical] sql-injection at target-app.mjs:58, http://localhost:3100/products (parameter "search")
          [SAST+DAST, confidence 0.88]
```

---

## 📦 Install in depth

There are two ways to use the package. Pick the one that fits.

| | ⚡ Try it on your machine | 👥 Add it to your project (team setup) |
|---|---|---|
| How | `claude mcp add ... npx -y <url>` | `npm install --save-dev <url>` + a committed `.mcp.json` |
| Setup | Every developer runs the command once | Once per repo; teammates just run `npm install` |
| Version | Can differ between machines | Pinned in `package.json`, the same for everyone |
| Config | Stored on each machine | `.mcp.json` lives in git |
| Best for | A quick try, personal use | Team projects, demos, CI |

### ⚡ What the install command does

```bash
claude mcp add aegiscode -- npx -y https://github.com/aegiscode-fyp/aegiscode/releases/download/mcp-server-v0.1.0/aegiscode-mcp-server-0.1.0.tgz
```

```text
claude mcp add aegiscode -- npx -y https://github.com/.../aegiscode-mcp-server-0.1.0.tgz
└────┬───────┘ └───┬───┘ └┬┘ └┬┘ └┬┘ └──────────────────────┬─────────────────────────┘
     1             2      3   4   5                         6
```

| # | Part | Meaning |
|---|---|---|
| 1 | `claude mcp add` | Claude Code command: register a new MCP server |
| 2 | `aegiscode` | The server's name in Claude Code. Tools appear as `mcp__aegiscode__scan_static` and so on; remove it with `claude mcp remove aegiscode` |
| 3 | `--` | Everything after it is the command that starts the server, not an option for Claude |
| 4 | `npx` | Downloads a package and runs it, without a permanent install |
| 5 | `-y` | Answers "yes" to npx's install prompt, because Claude Code starts the server in the background where nobody can answer |
| 6 | `https://...tgz` | Where the package comes from: the file on the GitHub release instead of the npm registry |

<details>
<summary><b>What happens step by step</b></summary>

1. **When you run the command:** Claude Code only saves the setting (name `aegiscode`, command `npx -y <url>`). Nothing is downloaded or started yet.
2. **When Claude Code starts:** it runs `npx -y <url>`. npx downloads the `.tgz` the first time (later from its cache) together with its two dependencies (MCP SDK and zod), and starts the `aegiscode-mcp` program. Claude Code talks to it over **stdio** and receives the list of six tools.
3. **When you ask "scan this project":** Claude calls `scan_static`. The scan runs **on your machine**; only the structured result goes back to the agent.

</details>

<details>
<summary><b>Useful options</b></summary>

Make it available in **every** project, not only the folder you ran the command in:

```bash
claude mcp add --scope user aegiscode -- npx -y https://github.com/aegiscode-fyp/aegiscode/releases/download/mcp-server-v0.1.0/aegiscode-mcp-server-0.1.0.tgz
```

Pass dashboard settings with `-e`, **before** the `--`:

```bash
claude mcp add aegiscode -e AEGISCODE_URL=https://dashboard.example.com -e AEGISCODE_API_KEY=aegis_... -- npx -y https://github.com/aegiscode-fyp/aegiscode/releases/download/mcp-server-v0.1.0/aegiscode-mcp-server-0.1.0.tgz
```

Check that it is connected:

```bash
claude mcp list
```

Once the npm package is published, the URL can be replaced by its name: `npx -y @aegiscode/mcp-server`.

</details>

### 👥 Add it to your project (team setup)

**1. Install the package as a dev dependency** in your project folder:

```bash
npm install --save-dev https://github.com/aegiscode-fyp/aegiscode/releases/download/mcp-server-v0.1.0/aegiscode-mcp-server-0.1.0.tgz
```

`package.json` now lists `@aegiscode/mcp-server`, and the command `node_modules/.bin/aegiscode-mcp` exists. It is a
development tool, so it does not become part of your app's production code.

**2. Register it for the project.** For Claude Code:

```bash
claude mcp add --scope project aegiscode -- npx aegiscode-mcp
```

This time there is no `-y` and no URL: `npx aegiscode-mcp` runs the copy installed in `node_modules`, and downloads
nothing. The command writes **`.mcp.json`** to the project root:

```json
{
  "mcpServers": {
    "aegiscode": {
      "command": "npx",
      "args": ["aegiscode-mcp"]
    }
  }
}
```

**Commit `.mcp.json`.** Anyone who clones the repo and runs `npm install` gets the server; Claude Code asks them
once to approve it. For **Cursor**, put the same JSON in `.cursor/mcp.json`.

**3. Keep scan results out of git.** Add this to `.gitignore`:

```gitignore
.aegiscode/
```

**4. Optional: dashboard upload without committing secrets.** Never write the API key into `.mcp.json`. Claude Code
expands `${...}` from each developer's environment, and CI can fill it from a secret:

```json
{
  "mcpServers": {
    "aegiscode": {
      "command": "npx",
      "args": ["aegiscode-mcp"],
      "env": {
        "AEGISCODE_URL": "${AEGISCODE_URL}",
        "AEGISCODE_API_KEY": "${AEGISCODE_API_KEY}",
        "AEGISCODE_PATH_KEY": "${AEGISCODE_PATH_KEY}"
      }
    }
  }
}
```

Your project then looks like this:

```text
my-app/
├── .mcp.json          ← commit (Claude Code)
├── .cursor/mcp.json   ← commit (Cursor, optional)
├── .gitignore         ← contains .aegiscode/
├── package.json       ← devDependencies: @aegiscode/mcp-server
└── src/ ...
```

**Updating:** install the new release's URL the same way, e.g. `npm install --save-dev <url of v0.2.0>`.

> [!IMPORTANT]
> The package provides a **command** (`aegiscode-mcp`) for MCP clients, not a library: there is nothing to
> `import` from `@aegiscode/mcp-server` in your code. Programmatic and CI use will come with the `@aegiscode/cli`
> package.

### ✅ Requirements

| Needed for | Requirement |
|---|---|
| Everything | Node.js 22 or newer |
| `scan_static` | Docker running, **or** [Semgrep](https://semgrep.dev) installed locally |
| `scan_dynamic` | Docker running. The first scan downloads the OWASP ZAP image (about 2.3 GB); to work offline later, pull it once while online: `docker pull ghcr.io/zaproxy/zaproxy:2.17.1` |
| Long dynamic scans | Raise your agent's MCP tool timeout, e.g. `MCP_TOOL_TIMEOUT=600000` for Claude Code |

---

## 🧰 MCP tools

| Tool | What it does | Changes anything? |
|---|---|:---:|
| 🏓 `ping` | Checks the server and lists its tools and engines | ❌ |
| 🔍 `scan_static` | Scans the project's JS/TS code with Semgrep and 65 bundled AegisCode rules | ❌ (writes `.aegiscode/`) |
| 💥 `scan_dynamic` | Attacks your **running** app with OWASP ZAP: crawls it and the routes in your code, then sends SQL injection, XSS, path traversal, command and code injection, and open redirect attacks. Local and private-network targets only, unless you allow a remote one | ❌ (real attacks) |
| 📋 `get_findings` | Returns the saved findings of every engine, merged when SAST and DAST describe the same bug | ❌ |
| 👀 `preview_upload` | Shows the exact anonymized JSON that would be sent to the dashboard. Sends nothing | ❌ |
| 📤 `upload_findings` | Sends that previewed payload, only if the results have not changed since the preview | ✅ |

> [!WARNING]
> `scan_dynamic` sends real attacks. Only scan applications you own.

---

## 🎯 What it finds

**SAST:** 65 rules in 12 vulnerability classes, each rule with its own positive and negative tests. The taint rules recognise common validation (allow-list lookups, host checks on parsed URLs, base-folder checks on paths, type checks before NoSQL queries), so code that already validates its input is not reported. Request data passed to a helper function in the same file that uses it in a sink is followed too, and reported at the call.
Taint rules follow user input from web frameworks (Express, Koa, NestJS, Fastify, Hapi, Next.js), WebSocket and socket.io messages, command-line arguments and serverless events. Generic rules flag the dangerous call itself (string-built SQL, shell commands, `eval`, unsafe deserialization, templates built from variables), so they work on any JavaScript, wherever the input comes from.

```mermaid
%%{init: {"theme": "base", "pie": {"textPosition": 0.86}, "themeVariables": {
  "pie1": "#4C9BE8", "pie2": "#E8746A", "pie3": "#6CC17C", "pie4": "#F5D547",
  "pie5": "#A583E0", "pie6": "#4DC4C4", "pie7": "#E0A030", "pie8": "#F28EC0",
  "pie9": "#9ACD32", "pie10": "#E2BE86", "pie11": "#8C9EFF", "pie12": "#FF9F5A",
  "pieOpacity": "1", "pieStrokeColor": "#FFFFFF", "pieStrokeWidth": "2px",
  "pieOuterStrokeColor": "#8B949E", "pieOuterStrokeWidth": "1px",
  "pieSectionTextColor": "#1B1F24", "pieSectionTextSize": "13px",
  "pieTitleTextColor": "#8B949E", "pieTitleTextSize": "20px",
  "pieLegendTextColor": "#8B949E", "pieLegendTextSize": "15px"
}}}%%
pie showData
    title SAST rules per vulnerability class
    "XSS" : 10
    "Hard-coded secrets" : 8
    "SQL injection" : 7
    "Weak cryptography" : 7
    "Code injection" : 7
    "Command injection" : 4
    "Prototype pollution" : 5
    "Insecure auth config" : 6
    "NoSQL injection" : 4
    "Path traversal" : 4
    "SSRF" : 2
    "Open redirect" : 1
```

**DAST:** a targeted OWASP ZAP 2.17.1 active scan, capped at about 5 minutes, using only these rules:

| ZAP rule | Attack | Severity |
|---|---|---|
| `40018` | SQL injection | 🔴 critical |
| `40012` | Reflected XSS | 🟠 high |
| `40014` | Persistent XSS | 🟠 high |
| `40026` | DOM-based XSS (headless Firefox in the ZAP image) | 🟠 high |
| `6` | Path traversal | 🟠 high |
| `90020` | OS command injection | 🔴 critical |
| `90019` | Server-side code injection | 🔴 critical |
| `90035` | Server-side template injection | 🔴 critical |
| `20019` | External (open) redirect | 🟡 medium |

Query strings, request bodies and URL path segments (route parameters such as `/files/:name`) are attacked. Without explicit `paths`, `scan_dynamic` seeds the scan with the GET routes declared in the project's code (route parameters and the query parameters each handler reads filled with sample values), so routes no page links to are attacked too. Two scan threads keep the browsers of the DOM XSS rule within a laptop's memory. The browser's own service hosts (Mozilla remote settings, telemetry, safe browsing, updates) are resolved to 127.0.0.1 inside the ZAP container, so a scan sends nothing to the internet; a network capture confirms it (see `aegiscode-demo-apps/evaluation/zero-upload`).

ZAP's passive checks (missing security headers and the like) are added once per rule, not once per page.

Every finding is mapped to a **CWE** and to the **OWASP Top 10, 2021 and 2025**.

---

## 🏗️ Architecture

```mermaid
flowchart TB
    A["🤖 AI coding agent<br/>Claude Code · Cursor · Windsurf"]

    subgraph Local["💻 Developer machine: nothing leaves without approval"]
        M["MCP server<br/>6 tools"]
        P["ScanPipeline"]
        S["🔍 SAST engine<br/>Semgrep + 65 rules<br/>Docker --network none"]
        D["💥 DAST engine<br/>OWASP ZAP 2.17.1<br/>targeted active scan"]
        F[(".aegiscode/findings.json")]
        C["🔗 CorrelationEngine<br/>rule-based"]
        N["🔒 Anonymizer<br/>allow-list + HMAC"]
        M --> P
        P --> S
        P --> D
        S --> F
        D --> F
        F --> C --> N
    end

    subgraph Platform["☁️ AegisCode platform"]
        I["Ingest API<br/>write-only key"] --> B["Dashboard<br/>trends · OWASP · history"]
    end

    A <-->|"stdio · JSON-RPC"| M
    N -->|"HTTPS · anonymized metadata<br/>only after preview + approval"| I
```

<details>
<summary><b>📦 Monorepo layout</b></summary>

```text
aegiscode/
├── packages/
│   ├── core/          domain model, ScanPipeline, CorrelationEngine, Anonymizer, ingest client
│   ├── engine-sast/   Semgrep runner (local or Docker), output parser, 65 rules + tests
│   ├── engine-dast/   ZAP plan builder, Docker runner, report parser, e2e demo shop
│   └── mcp-server/    MCP tools, published as ONE bundled package (@aegiscode/mcp-server)
├── .github/workflows/ CI: build + test on Node 22 and 26, Semgrep rule tests
└── turbo.json         Turborepo task graph
```

`core` and the engines are private workspace packages. `tsup` bundles them into `mcp-server`, so users
install a single package.

</details>

<details>
<summary><b>🧩 Core domain model</b> (from the SRS class diagram)</summary>

```mermaid
classDiagram
    direction LR
    class ScanEngine {
        <<abstract>>
        +engineType
        +checkPrerequisites()
        +scan(target, options)
        #normalize(raw)
    }
    class SastEngine
    class DastEngine
    class ScanPipeline {
        +performStaticScan(path)
        +performDynamicScan(url, options)
        +runScan(engine, target)
        +getCorrelatedFindings(filter)
        +previewPayload(options)
        +transmit(preview, client)
    }
    class Finding {
        +findingId
        +engine
        +vulnerabilityType
        +severity
        +location
        +confidence
        +overlaps(other)
    }
    class CorrelatedFinding {
        +reportingEngines
        +confidenceScore
        +locations
        +addSource(finding)
    }
    class CorrelationEngine {
        +matchRules
        +correlate(findings)
        +isDuplicate(a, b)
    }
    class Anonymizer {
        +redactionRules
        +anonymize(finding)
    }
    class FindingsStore
    class IngestClient {
        +send(payload)
    }

    ScanEngine <|-- SastEngine
    ScanEngine <|-- DastEngine
    ScanPipeline o-- ScanEngine : runs
    ScanPipeline --> FindingsStore : saves
    ScanPipeline --> CorrelationEngine
    ScanPipeline --> Anonymizer
    ScanEngine ..> Finding : produces
    CorrelationEngine ..> CorrelatedFinding : builds
    CorrelatedFinding o-- Finding : sources
    Anonymizer ..> CorrelatedFinding : reads
    ScanPipeline ..> IngestClient : transmit
```

</details>

---

## 🔗 How correlation works

Correlation is **deterministic and rule-based**, with no machine learning (SRS NFR-22). Two findings are
merged when they have the same vulnerability type and one of these rules matches:

```mermaid
flowchart TD
    Start(["Two findings of the same type"]) --> Q1{"Same file and line?<br/>or same URL and parameter?"}
    Q1 -->|yes| Same["✅ same-location<br/>e.g. SAST + IAST, or ZAP's two XSS rules"]
    Q1 -->|no| Q2{"DAST hit on a URL parameter?"}
    Q2 -->|no| Apart["Kept apart"]
    Q2 -->|yes| Q3{"Route found in the code?<br/>app.get('/products', ...)"}
    Q3 -->|no| Apart
    Q3 -->|yes| Q4{"SAST finding inside that<br/>handler, and the handler<br/>reads the parameter?"}
    Q4 -->|no| Apart
    Q4 -->|yes| Route["✅ route-handler<br/>one finding, SAST + DAST"]
```

**Confidence score:** each engine counts once, with its most confident finding (low 0.4, medium 0.6,
high 0.8). Agreeing engines raise the score:

$$\text{confidence} = 1 - \prod_{\text{engine}} \left(1 - p_{\text{engine}}\right)$$

For example, SAST high (0.8) plus DAST medium (0.6) gives **0.92**.

---

## 🔒 Zero upload by design

```mermaid
flowchart LR
    subgraph Stays["🏠 Stays on your machine"]
        direction TB
        s1["Source code & snippets"] ~~~ s2["Messages & fix text"] ~~~ s3["Secrets & string literals"]
        s3 ~~~ s4["Absolute paths"] ~~~ s5["Query strings, parameter values,<br/>ZAP attack strings"]
        s5 ~~~ s6["Page names<br/>(only keyed hashes are sent)"]
    end
    subgraph Leaves["📤 Sent, after you approve"]
        direction TB
        l1["Fingerprint (SHA-256)"] ~~~ l2["Type · severity · CWE · OWASP"] ~~~ l3["Reporting engines · confidence"]
        l3 ~~~ l4["Project-relative file + line<br/>(HMAC in strict mode)"] ~~~ l5["Rule ids · scan timing"]
    end
    Stays == "Anonymizer allow-list:<br/>unknown fields are dropped" ==> Leaves
```

<details>
<summary><b>What an uploaded finding looks like</b></summary>

```json
{
  "fingerprint": "25dee3f7df5cadd26b6553caf8064d746ef6bd573a787ac71d7d9ff59fd690d0",
  "vulnerabilityType": "sql-injection",
  "severity": "critical",
  "reportingEngines": ["SAST", "DAST"],
  "confidenceScore": 0.88,
  "cwe": "CWE-89",
  "location": {
    "file": "src/routes/products.js",
    "line": 58,
    "endpoint": "sha256:7d0ba875…",
    "param": "sha256:74a09c41…"
  },
  "ruleIds": ["aegiscode.javascript.sql-injection.tainted-query", "zap-40018"],
  "owasp": ["A03:2021", "A05:2025"]
}
```

No code, no message, no URL, no page name.

</details>

### The upload flow

```mermaid
sequenceDiagram
    autonumber
    actor Dev as Developer
    participant Agent as AI agent
    participant MCP as AegisCode MCP server
    participant API as Platform ingest API

    Dev->>Agent: "Send the results to the dashboard"
    Agent->>MCP: preview_upload
    MCP-->>Agent: exact anonymized JSON + previewId
    Agent-->>Dev: shows the payload
    Dev->>Agent: "Yes, send it"
    Agent->>MCP: upload_findings(previewId)
    MCP->>MCP: rebuild payload, refuse if it changed
    MCP->>API: POST /api/v1/ingest (Bearer key, HTTPS)
    API-->>MCP: 201 · new / fixed / reopened
    MCP-->>Agent: summary
    Note over MCP,API: Same results again → same submissionId → stored only once
```

- **Fingerprints stay stable:** a bug inside a route handler gets the same identity whether SAST, DAST or both found it, and adding lines above a bug does not make it "new".
- **Safe retries:** `submissionId` is derived from the payload, so a retry is never stored twice.
- **Partial scans close nothing:** a scan of one folder is sent as `scope: "partial"`.
- **The key stays safe:** https only (http only to `localhost`), and redirects are never followed.

---

## 🗺️ Roadmap

```mermaid
flowchart LR
    subgraph Done["✅ Done"]
        direction TB
        d1["Core domain + pipeline"] --> d2["MCP server"] --> d3["SAST engine · 65 rules"]
        d3 --> d4["DAST engine · OWASP ZAP"] --> d5["Correlation engine"] --> d6["Anonymizer + upload"]
    end
    subgraph Next["⏭️ Next"]
        direction TB
        n1["CLI + CI security gate"] --> n2["GitHub Action"] --> n3["IAST middleware"]
        n3 --> n4["VS Code extension"] --> n5["Precision / recall evaluation"]
    end
    Done ==> Next
```

- [x] Core domain, pipeline and local findings store
- [x] MCP server with structured, agent-friendly results
- [x] SAST: 65 own Semgrep rules, local or offline Docker
- [x] DAST: targeted OWASP ZAP scan in Docker
- [x] Rule-based SAST ↔ DAST correlation with confidence scores
- [x] Anonymizer, payload preview and ingest client (platform contract 1.1)
- [ ] `@aegiscode/cli` with a CI security gate
- [ ] GitHub Action with pull-request comments
- [ ] IAST middleware for Express (SQL injection)
- [ ] VS Code extension
- [ ] Benchmark: precision, recall and scan time per engine

---

## 🛠️ Development

```bash
git clone https://github.com/aegiscode-fyp/aegiscode.git
cd aegiscode
npm ci
npm run build       # all packages (Turborepo)
npm run typecheck
npm test            # 261 unit and integration tests
```

<details>
<summary><b>More commands</b></summary>

| Command | What it does |
|---|---|
| `node packages/engine-sast/scripts/test-rules.mjs` | Runs `semgrep --test` on all 65 rules, offline in Docker |
| `AEGISCODE_E2E=1 npm test -w @aegiscode/engine-dast` | Real ZAP scan of the vulnerable and safe demo shop |
| `npm run smoke -w @aegiscode/mcp-server` | Starts the built server over stdio and calls `ping` |
| `node packages/engine-dast/e2e/target-app.mjs vulnerable` | Runs the demo shop with three planted bugs on `127.0.0.1:3100` |

</details>

**Contributing:** branch from `main` as `<type>/<short-name>`, write
[Conventional Commits](https://www.conventionalcommits.org), and open a pull request. CI must pass on
Node 22 and 26.

---

## 🎓 About

AegisCode is a final-year project of the Department of Software Engineering,
**FAST-NUCES Chiniot-Faisalabad**, supervised by **Sir Tahir Farooq**.

| Team |
|:---:|
| Muhammad Ali · Abdul Wahab · Tayyab Mujahid |

Related repositories:
[`aegiscode-platform`](https://github.com/aegiscode-fyp/aegiscode-platform) (dashboard and ingest API) ·
[`aegiscode-demo-apps`](https://github.com/aegiscode-fyp/aegiscode-demo-apps) (deliberately vulnerable test apps)

<div align="center">

Released under the [MIT License](LICENSE).

**⭐ Star the repo if AegisCode helps you ship safer code.**

</div>
