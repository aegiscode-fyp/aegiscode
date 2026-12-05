import { mkdtemp, writeFile } from "node:fs/promises";
import { createServer as createHttpServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type EngineScanResult, type EngineType, Finding, ScanEngine } from "@aegiscode/core";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { SilentLogger } from "../logging/Logger.js";
import { createServer } from "../server/createServer.js";

const KEY = "aegis_k3j9x2ab_0123456789abcdefghijABCDEFGHIJ_-0123456789ab";
const SECRET = "sk_live_51HxQ2v9Z";

/** Stands in for Semgrep: one hard-coded secret in app.js. */
class SecretEngine extends ScanEngine {
  readonly engineType: EngineType = "SAST";
  async checkPrerequisites(): Promise<void> {}
  async scan(): Promise<EngineScanResult> {
    return this.normalize(undefined);
  }
  protected normalize(_raw: unknown): EngineScanResult {
    const finding = new Finding({
      findingId: "s1",
      engine: "SAST",
      vulnerabilityType: "hardcoded-secret",
      severity: "high",
      confidence: "high",
      message: `Hard-coded secret "${SECRET}". Move it to an environment variable.`,
      location: { file: "app.js", line: 1 },
      ruleId: "aegiscode.javascript.hardcoded-secret.api-key",
      cwe: "CWE-798",
    });
    return { findings: [finding], warnings: [] };
  }
}

let platform: Server | undefined;
afterEach(() => platform?.close());

/** A stand-in for the dashboard's ingest endpoint; records what it received. */
async function startPlatform(): Promise<{ url: string; bodies: string[] }> {
  const bodies: string[] = [];
  platform = createHttpServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      bodies.push(body);
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ submissionId: "sub_1", received: 1, new: 1, fixed: 0, reopened: 0 }));
    });
  });
  await new Promise<void>((done) => platform!.listen(0, "127.0.0.1", done));
  return { url: `http://127.0.0.1:${(platform!.address() as AddressInfo).port}`, bodies };
}

async function connect(env: Record<string, string>): Promise<{ client: Client; projectDir: string }> {
  const projectDir = await mkdtemp(join(tmpdir(), "aegiscode-upload-"));
  await writeFile(join(projectDir, "app.js"), `const key = "${SECRET}";\n`);
  const server = createServer({ projectDir, engines: [new SecretEngine()], logger: new SilentLogger(), env });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.start(serverSide);
  const client = new Client({ name: "test-agent", version: "1.0.0" });
  await client.connect(clientSide);
  return { client, projectDir };
}

const text = (result: Awaited<ReturnType<Client["callTool"]>>) => (result.content as { text: string }[])[0]!.text;

describe("preview_upload and upload_findings", () => {
  it("previews the exact payload, then sends exactly that and nothing else", async () => {
    const fake = await startPlatform();
    const { client } = await connect({ AEGISCODE_URL: fake.url, AEGISCODE_API_KEY: KEY });
    await client.callTool({ name: "scan_static", arguments: {} });

    const preview = await client.callTool({ name: "preview_upload", arguments: {} });
    const shown = preview.structuredContent as { previewId: string; endpoint: string; payload: object };
    expect(fake.bodies).toEqual([]);
    expect(shown.endpoint).toBe(`${fake.url}/api/v1/ingest`);
    expect(text(preview)).toContain("Nothing has been sent.");
    expect(text(preview)).toContain(`previewId "${shown.previewId}"`);

    const sent = await client.callTool({ name: "upload_findings", arguments: { previewId: shown.previewId } });
    expect(sent.isError).toBeFalsy();
    expect(text(sent)).toBe(`Sent 1 finding(s) to ${fake.url}/api/v1/ingest (submission sub_1): 1 new, 0 fixed, 0 reopened.`);
    expect(fake.bodies).toHaveLength(1);
    expect(JSON.parse(fake.bodies[0]!)).toEqual(shown.payload);
    // Zero-upload: no code, secret, message or absolute path left the machine; only the relative path and line.
    for (const leaked of [SECRET, "const key", "environment variable", tmpdir()]) {
      expect(fake.bodies[0]).not.toContain(leaked);
    }
    const sentFinding = JSON.parse(fake.bodies[0]!).findings[0];
    expect(sentFinding.location).toEqual({ file: "app.js", line: 1 });
    expect(sentFinding.ruleIds).toEqual(["aegiscode.javascript.hardcoded-secret.api-key"]);
    await client.close();
  });

  it("hashes file paths in strict mode and says where the key is", async () => {
    const { client } = await connect({});
    await client.callTool({ name: "scan_static", arguments: {} });
    const preview = await client.callTool({ name: "preview_upload", arguments: { redactPaths: true } });
    const payload = (preview.structuredContent as { payload: { findings: { location: { file: string } }[] } }).payload;
    expect(payload.findings[0]!.location.file).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(text(preview)).toContain(".aegiscode/path-key (just created)");
    expect(text(preview)).toContain("AEGISCODE_PATH_KEY");
    await client.close();
  });

  it("sends nothing when the previewId does not match the current results", async () => {
    const fake = await startPlatform();
    const { client } = await connect({ AEGISCODE_URL: fake.url, AEGISCODE_API_KEY: KEY });
    await client.callTool({ name: "scan_static", arguments: {} });

    const result = await client.callTool({ name: "upload_findings", arguments: { previewId: "0123456789abcdef" } });
    expect(result.isError).toBe(true);
    expect(text(result)).toMatch(/^INVALID_INPUT: The results changed since that preview/);
    expect(fake.bodies).toEqual([]);
    await client.close();
  });

  it("previews without a platform and explains how to configure one", async () => {
    const { client } = await connect({});
    await client.callTool({ name: "scan_static", arguments: {} });

    const preview = await client.callTool({ name: "preview_upload", arguments: {} });
    expect(preview.isError).toBeFalsy();
    expect((preview.structuredContent as { endpoint: null }).endpoint).toBeNull();
    expect(text(preview)).toContain("Warning: Uploading needs AEGISCODE_URL");

    const previewId = (preview.structuredContent as { previewId: string }).previewId;
    const upload = await client.callTool({ name: "upload_findings", arguments: { previewId } });
    expect(text(upload)).toMatch(/^INVALID_INPUT: Uploading needs AEGISCODE_URL/);
    await client.close();
  });

  it("reports a failed upload and keeps the local results (NFR-10)", async () => {
    const { client } = await connect({ AEGISCODE_URL: "http://127.0.0.1:9", AEGISCODE_API_KEY: KEY });
    await client.callTool({ name: "scan_static", arguments: {} });
    const { previewId } = (await client.callTool({ name: "preview_upload", arguments: {} })).structuredContent as {
      previewId: string;
    };

    const upload = await client.callTool({ name: "upload_findings", arguments: { previewId } });
    expect(upload.isError).toBe(true);
    expect(text(upload)).toMatch(/^UPLOAD_FAILED: Could not reach the platform/);
    expect(text(upload)).not.toContain(KEY);
    const stored = await client.callTool({ name: "get_findings", arguments: {} });
    expect((stored.structuredContent as { total: number }).total).toBe(1);
    await client.close();
  });
});

/** Stands in for ZAP: one SQL injection on /products?search. */
class ProductsDastEngine extends ScanEngine {
  readonly engineType: EngineType = "DAST";
  async checkPrerequisites(): Promise<void> {}
  async scan(): Promise<EngineScanResult> {
    return this.normalize(undefined);
  }
  protected normalize(_raw: unknown): EngineScanResult {
    const finding = new Finding({
      findingId: "d1",
      engine: "DAST",
      vulnerabilityType: "sql-injection",
      severity: "critical",
      message: "Parameter \"search\" of GET http://localhost:3100/products is vulnerable. ZAP's attack: ' OR 1=1 --",
      location: { url: "http://localhost:3100/products", param: "search" },
      ruleId: "zap-40018",
    });
    return { findings: [finding], warnings: [] };
  }
}

describe("dynamic findings in the upload", () => {
  async function previewDast(env: Record<string, string>) {
    const projectDir = await mkdtemp(join(tmpdir(), "aegiscode-upload-dast-"));
    const server = createServer({ projectDir, engines: [new ProductsDastEngine()], logger: new SilentLogger(), env });
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.start(serverSide);
    const client = new Client({ name: "test-agent", version: "1.0.0" });
    await client.connect(clientSide);
    await client.callTool({ name: "scan_dynamic", arguments: { targetUrl: "http://localhost:3100" } });
    const preview = await client.callTool({ name: "preview_upload", arguments: {} });
    await client.close();
    return preview.structuredContent as { payload: { findings: { location?: Record<string, string> }[] } };
  }

  it("sends keyed hashes of the page and parameter by default", async () => {
    const { payload } = await previewDast({ AEGISCODE_PATH_KEY: "team-shared-secret-1" });
    expect(payload.findings[0]!.location).toEqual({
      endpoint: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
      param: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
    });
    expect(JSON.stringify(payload)).not.toMatch(/products|search|localhost|OR 1=1/);
    // Same key, same hashes on another computer.
    const again = await previewDast({ AEGISCODE_PATH_KEY: "team-shared-secret-1" });
    expect(again.payload.findings[0]!.location).toEqual(payload.findings[0]!.location);
  });

  it("sends the page and parameter in clear text only with AEGISCODE_SEND_ENDPOINTS=1", async () => {
    const { payload } = await previewDast({ AEGISCODE_SEND_ENDPOINTS: "1" });
    expect(payload.findings[0]!.location).toEqual({ endpoint: "/products", param: "search" });
  });
});
