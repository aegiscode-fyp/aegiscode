import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type EngineScanResult,
  type EngineType,
  Finding,
  ScanEngine,
  type ScanOptions,
  TargetUnreachableError,
} from "@aegiscode/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it } from "vitest";
import { SilentLogger } from "../logging/Logger.js";
import { createServer } from "../server/createServer.js";

/** Stands in for ZAP: returns one finding per call and remembers what it was asked to scan. */
class FakeDastEngine extends ScanEngine {
  readonly engineType: EngineType = "DAST";
  readonly calls: { target: string; options?: ScanOptions }[] = [];

  constructor(private readonly reachable = true) {
    super();
  }

  async checkPrerequisites(): Promise<void> {}

  async scan(target: string, options?: ScanOptions): Promise<EngineScanResult> {
    if (!this.reachable) throw new TargetUnreachableError(`${target} did not answer.`);
    this.calls.push({ target, options });
    return this.normalize(undefined);
  }

  protected normalize(_raw: unknown): EngineScanResult {
    const finding = new Finding({
      findingId: "d1",
      engine: "DAST",
      vulnerabilityType: "sql-injection",
      severity: "critical",
      message: 'Parameter "search" of GET http://localhost:3100/products is vulnerable. Use parameterized queries.',
      location: { url: "http://localhost:3100/products", param: "search" },
      ruleId: "zap-40018",
      cwe: "CWE-89",
    });
    return { findings: [finding], warnings: [] };
  }
}

async function connect(engine: ScanEngine, files: Record<string, string> = {}): Promise<Client> {
  const projectDir = await mkdtemp(join(tmpdir(), "aegiscode-dast-tool-"));
  for (const [name, text] of Object.entries(files)) await writeFile(join(projectDir, name), text);
  const server = createServer({ projectDir, engines: [engine], logger: new SilentLogger() });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.start(serverSide);
  const client = new Client({ name: "test-agent", version: "1.0.0" });
  await client.connect(clientSide);
  return client;
}

describe("scan_dynamic", () => {
  it("attacks the routes declared in the code when no paths are given", async () => {
    const engine = new FakeDastEngine();
    const client = await connect(engine, {
      "app.js": 'app.get("/products", (req, res) => res.send(req.query.search));\napp.post("/login", (req, res) => res.end());\n',
    });
    const result = await client.callTool({ name: "scan_dynamic", arguments: { targetUrl: "http://localhost:3100" } });
    expect(result.isError).toBeFalsy();
    expect(engine.calls[0]!.options).toEqual({ seedUrls: ["http://localhost:3100/products?search=1"] });
  });

  it("scans a local app with the given paths and reports the vulnerable parameter", async () => {
    const engine = new FakeDastEngine();
    const client = await connect(engine);
    const result = await client.callTool({
      name: "scan_dynamic",
      arguments: { targetUrl: "http://localhost:3100", paths: ["/products?search=apple"] },
    });
    expect(result.isError).toBeFalsy();
    expect(engine.calls).toEqual([
      { target: "http://localhost:3100/", options: { seedUrls: ["http://localhost:3100/products?search=apple"] } },
    ]);
    expect((result.structuredContent as { counts: { critical: number } }).counts.critical).toBe(1);
    expect((result.content as { text: string }[])[0]!.text).toContain(
      '- [critical] sql-injection at http://localhost:3100/products (parameter "search")',
    );
    const stored = await client.callTool({ name: "get_findings", arguments: { engine: "DAST" } });
    expect((stored.structuredContent as { total: number }).total).toBe(1);
    await client.close();
  });

  it("refuses a public target unless allowRemoteTarget is set", async () => {
    const engine = new FakeDastEngine();
    const client = await connect(engine);
    const refused = await client.callTool({ name: "scan_dynamic", arguments: { targetUrl: "https://example.com" } });
    expect(refused.isError).toBe(true);
    expect((refused.content as { text: string }[])[0]!.text).toMatch(/^INVALID_INPUT: example\.com is not on this computer/);
    const allowed = await client.callTool({
      name: "scan_dynamic",
      arguments: { targetUrl: "https://example.com", allowRemoteTarget: true },
    });
    expect(allowed.isError).toBeFalsy();
    await client.close();
  });

  it("reports a stopped app as TARGET_UNREACHABLE, never as a clean scan", async () => {
    const client = await connect(new FakeDastEngine(false));
    const result = await client.callTool({ name: "scan_dynamic", arguments: { targetUrl: "http://localhost:3999" } });
    expect(result.isError).toBe(true);
    expect((result.content as { text: string }[])[0]!.text).toMatch(/^TARGET_UNREACHABLE: /);
    await client.close();
  });

  it("rejects a URL that is not http(s)", async () => {
    const client = await connect(new FakeDastEngine());
    const result = await client.callTool({ name: "scan_dynamic", arguments: { targetUrl: "file:///etc/passwd" } });
    expect(result.isError).toBe(true);
    await client.close();
  });
});

describe("get_findings after scan_static and scan_dynamic", () => {
  it("merges the SAST and DAST findings of the same bug", async () => {
    const projectDir = await mkdtemp(join(tmpdir(), "aegiscode-correlate-"));
    await writeFile(
      join(projectDir, "app.js"),
      'app.get("/products", (req, res) => {\n  db.query("SELECT * FROM p WHERE name = \'" + req.query.search + "\'");\n});\n',
    );
    const sast = new FixedSastEngine([
      new Finding({
        findingId: "s1",
        engine: "SAST",
        vulnerabilityType: "sql-injection",
        severity: "high",
        confidence: "high",
        message: "SQL query built from request input. Use placeholders.",
        location: { file: "app.js", line: 2, column: 3 },
        ruleId: "aegiscode.javascript.sql-injection.tainted-query",
      }),
    ]);
    const server = createServer({ projectDir, engines: [sast, new FakeDastEngine()], logger: new SilentLogger() });
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.start(serverSide);
    const client = new Client({ name: "test-agent", version: "1.0.0" });
    await client.connect(clientSide);

    await client.callTool({ name: "scan_static", arguments: {} });
    await client.callTool({ name: "scan_dynamic", arguments: { targetUrl: "http://localhost:3100" } });
    const result = await client.callTool({ name: "get_findings", arguments: {} });

    const output = result.structuredContent as {
      total: number;
      engineFindings: number;
      findings: { reportingEngines: string[]; severity: string; confidenceScore: number; matchedBy: string[] }[];
    };
    expect(output.total).toBe(1);
    expect(output.engineFindings).toBe(2);
    expect(output.findings[0]).toMatchObject({
      reportingEngines: ["SAST", "DAST"],
      severity: "critical",
      confidenceScore: 0.9,
      matchedBy: ["route-handler"],
    });
    expect((result.content as { text: string }[])[0]!.text).toContain(
      '- [critical] sql-injection at app.js:2, http://localhost:3100/products (parameter "search") [SAST+DAST, confidence 0.90]',
    );
    await client.close();
  });
});

/** Stands in for Semgrep with fixed findings. */
class FixedSastEngine extends ScanEngine {
  readonly engineType: EngineType = "SAST";
  constructor(private readonly findings: Finding[]) {
    super();
  }
  async checkPrerequisites(): Promise<void> {}
  async scan(): Promise<EngineScanResult> {
    return this.normalize(undefined);
  }
  protected normalize(_raw: unknown): EngineScanResult {
    return { findings: this.findings, warnings: [] };
  }
}
