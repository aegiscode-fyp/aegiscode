import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { EngineType } from "../domain/EngineType.js";
import { Finding } from "../domain/Finding.js";
import { type EngineScanResult, ScanEngine, type ScanOptions } from "../engines/ScanEngine.js";
import { DependencyError, InvalidInputError } from "../errors.js";
import { FindingsStore } from "../store/FindingsStore.js";
import { ScanPipeline } from "./ScanPipeline.js";

/** A pretend engine, so the pipeline can be tested without Semgrep or Docker. */
class FakeScanEngine extends ScanEngine {
  readonly engineType: EngineType = "SAST";
  async checkPrerequisites(): Promise<void> {}
  async scan(target: string): Promise<EngineScanResult> {
    return this.normalize({ target });
  }
  protected normalize(_raw: unknown): EngineScanResult {
    const findings = [
      new Finding({
        findingId: "1",
        engine: "SAST",
        vulnerabilityType: "xss",
        severity: "medium",
        message: "Reflected XSS",
        location: { file: "a.js", line: 1 },
      }),
      new Finding({
        findingId: "2",
        engine: "SAST",
        vulnerabilityType: "sql-injection",
        severity: "critical",
        message: "SQL injection",
        location: { file: "b.js", line: 9 },
      }),
    ];
    return { findings, warnings: ["b.js could not be fully parsed"] };
  }
}

async function tempDir(): Promise<string> {
  return mkdtemp(join(tmpdir(), "aegiscode-test-"));
}

describe("ScanPipeline", () => {
  it("runs an engine and stores the results", async () => {
    const dir = await tempDir();
    const store = new FindingsStore(dir);
    const pipeline = new ScanPipeline([new FakeScanEngine()], store);

    const result = await pipeline.performStaticScan(dir);

    expect(result.engine).toBe("SAST");
    expect(result.findings).toHaveLength(2);
    expect(result.warnings).toEqual(["b.js could not be fully parsed"]);
    const highOrWorse = await store.getFindings({ minSeverity: "high" });
    expect(highOrWorse.map((f) => f.vulnerabilityType)).toEqual(["sql-injection"]);
  });

  it("reports a missing engine as a DependencyError", async () => {
    const pipeline = new ScanPipeline([]);
    await expect(pipeline.runScan("DAST", "http://localhost:3000")).rejects.toBeInstanceOf(DependencyError);
  });

  it("rejects a path that does not exist", async () => {
    const pipeline = new ScanPipeline([new FakeScanEngine()]);
    await expect(pipeline.performStaticScan("/definitely/not/here")).rejects.toBeInstanceOf(InvalidInputError);
  });

  it("rejects non-http URLs for dynamic scans", () => {
    const pipeline = new ScanPipeline([]);
    expect(() => pipeline.validateUrl("ftp://example.com")).toThrow(InvalidInputError);
  });
});

/** Remembers the target and options of each DAST run. */
class RecordingDastEngine extends ScanEngine {
  readonly engineType: EngineType = "DAST";
  readonly calls: { target: string; options?: ScanOptions }[] = [];
  async checkPrerequisites(): Promise<void> {}
  async scan(target: string, options?: ScanOptions): Promise<EngineScanResult> {
    this.calls.push({ target, options });
    return this.normalize(undefined);
  }
  protected normalize(_raw: unknown): EngineScanResult {
    return { findings: [], warnings: [] };
  }
}

describe("ScanPipeline dynamic scans", () => {
  it("scans a local target and turns paths into URLs on it", async () => {
    const engine = new RecordingDastEngine();
    await new ScanPipeline([engine]).performDynamicScan("http://localhost:3000", { paths: ["/products?search=a"] });
    expect(engine.calls).toEqual([
      { target: "http://localhost:3000/", options: { seedUrls: ["http://localhost:3000/products?search=a"] } },
    ]);
  });

  it("refuses a public target unless allowRemoteTarget is set", async () => {
    const engine = new RecordingDastEngine();
    const pipeline = new ScanPipeline([engine]);
    await expect(pipeline.performDynamicScan("https://example.com")).rejects.toBeInstanceOf(InvalidInputError);
    await pipeline.performDynamicScan("https://example.com", { allowRemoteTarget: true });
    expect(engine.calls).toHaveLength(1);
  });

  it("refuses paths on another host and URLs with credentials", async () => {
    const pipeline = new ScanPipeline([new RecordingDastEngine()]);
    await expect(
      pipeline.performDynamicScan("http://localhost:3000", { paths: ["http://evil.test/x"] }),
    ).rejects.toThrow(/not on the target/);
    await expect(pipeline.performDynamicScan("http://user:pw@localhost:3000")).rejects.toBeInstanceOf(
      InvalidInputError,
    );
  });
});

/** Returns fixed findings, to test correlation across stored scans. */
class FixedEngine extends ScanEngine {
  constructor(
    readonly engineType: EngineType,
    private readonly findings: Finding[],
  ) {
    super();
  }
  async checkPrerequisites(): Promise<void> {}
  async scan(): Promise<EngineScanResult> {
    return this.normalize(null);
  }
  protected normalize(): EngineScanResult {
    return { findings: this.findings, warnings: [] };
  }
}

describe("ScanPipeline.getCorrelatedFindings", () => {
  it("merges the stored SAST and DAST results of the same bug", async () => {
    const dir = await tempDir();
    await writeFile(
      join(dir, "app.js"),
      'app.get("/products", (req, res) => {\n  db.query("SELECT " + req.query.search);\n});\n',
    );
    const sast = new FixedEngine("SAST", [
      new Finding({
        findingId: "s1",
        engine: "SAST",
        vulnerabilityType: "sql-injection",
        severity: "high",
        message: "SQL",
        location: { file: "app.js", line: 2 },
      }),
      new Finding({
        findingId: "s2",
        engine: "SAST",
        vulnerabilityType: "weak-crypto",
        severity: "low",
        message: "MD5",
        location: { file: "app.js", line: 9 },
      }),
    ]);
    const dast = new FixedEngine("DAST", [
      new Finding({
        findingId: "d1",
        engine: "DAST",
        vulnerabilityType: "sql-injection",
        severity: "critical",
        message: "ZAP",
        location: { url: "http://localhost:3000/products", param: "search" },
      }),
    ]);
    const pipeline = new ScanPipeline([sast, dast], new FindingsStore(dir));
    await pipeline.performStaticScan(dir);
    await pipeline.performDynamicScan("http://localhost:3000/");

    const all = await pipeline.getCorrelatedFindings();
    expect(all.engineFindings).toBe(3);
    expect(all.findings.map((f) => [f.vulnerabilityType, f.reportingEngines.join("+")])).toEqual([
      ["sql-injection", "SAST+DAST"],
      ["weak-crypto", "SAST"],
    ]);

    const dastOnly = await pipeline.getCorrelatedFindings({ engine: "DAST" });
    expect(dastOnly.findings).toHaveLength(1);
    const serious = await pipeline.getCorrelatedFindings({ minSeverity: "high" });
    expect(serious.findings.map((f) => f.severity)).toEqual(["critical"]);
  });

  it("returns nothing without a store", async () => {
    expect(await new ScanPipeline([]).getCorrelatedFindings()).toEqual({ engineFindings: 0, findings: [] });
  });
});

describe("ScanPipeline.previewPayload", () => {
  const sqli = (file = "app.js") =>
    new Finding({
      findingId: "s1",
      engine: "SAST",
      vulnerabilityType: "sql-injection",
      severity: "high",
      message: "SQL built from request input",
      location: { file, line: 1 },
      ruleId: "aegiscode.javascript.sql-injection.tainted-query",
      cwe: "CWE-89",
      owasp: ["A03:2021", "A05:2025"],
    });
  const options = (projectDir: string) => ({ projectDir, source: "mcp" as const, scannerVersion: "0.1.0" });

  it("builds the anonymized payload of a whole-project scan", async () => {
    const dir = await tempDir();
    await writeFile(join(dir, "app.js"), 'db.query("SELECT " + req.query.q);\n');
    const pipeline = new ScanPipeline([new FixedEngine("SAST", [sqli()])], new FindingsStore(dir));
    await pipeline.performStaticScan(dir);

    const preview = await pipeline.previewPayload({ ...options(dir), commit: "c".repeat(40) });

    expect(preview.warnings).toEqual([]);
    expect(preview.previewId).toMatch(/^[0-9a-f]{16}$/);
    expect(preview.payload.submissionId).toMatch(/^[0-9a-f-]{36}$/);
    expect(preview.payload.scan).toMatchObject({
      source: "mcp",
      scope: "full",
      engines: ["SAST"],
      incompleteEngines: [],
      scannerVersion: "0.1.0",
      commit: "c".repeat(40),
      durationsMs: { SAST: expect.any(Number) },
    });
    expect(preview.payload.findings).toEqual([
      {
        fingerprint: expect.stringMatching(/^[0-9a-f]{64}$/),
        vulnerabilityType: "sql-injection",
        severity: "high",
        reportingEngines: ["SAST"],
        confidenceScore: 0.5,
        cwe: "CWE-89",
        location: { file: "app.js", line: 1 },
        ruleIds: ["aegiscode.javascript.sql-injection.tainted-query"],
        owasp: ["A03:2021", "A05:2025"],
      },
    ]);
    expect(JSON.stringify(preview.payload)).not.toMatch(/SELECT|req\.query|SQL built/);
    // Same stored results, same preview and submission id.
    const again = await pipeline.previewPayload({ ...options(dir), commit: "c".repeat(40) });
    expect(again.previewId).toBe(preview.previewId);
    expect(again.payload.submissionId).toBe(preview.payload.submissionId);
  });

  it("sends a SAST scan of a sub-folder as partial, with project-relative paths", async () => {
    const dir = await tempDir();
    await mkdir(join(dir, "src"));
    const pipeline = new ScanPipeline([new FixedEngine("SAST", [sqli("db.js")])], new FindingsStore(dir));
    await pipeline.performStaticScan(join(dir, "src"));

    const preview = await pipeline.previewPayload(options(dir));

    expect(preview.payload.scan.scope).toBe("partial");
    expect(preview.payload.findings[0]!.location).toEqual({ file: "src/db.js", line: 1 });
    expect(preview.warnings.join(" ")).toMatch(/partial scan/);
  });

  it("lists an engine whose scan had warnings as incomplete", async () => {
    const dir = await tempDir();
    const pipeline = new ScanPipeline([new FakeScanEngine()], new FindingsStore(dir));
    await pipeline.performStaticScan(dir);

    const preview = await pipeline.previewPayload(options(dir));

    expect(preview.payload.scan.incompleteEngines).toEqual(["SAST"]);
    expect(JSON.stringify(preview.payload)).not.toContain("could not be fully parsed");
  });

  it("hashes paths with the project key in strict mode", async () => {
    const dir = await tempDir();
    const pipeline = new ScanPipeline([new FixedEngine("SAST", [sqli()])], new FindingsStore(dir));
    await pipeline.performStaticScan(dir);

    const preview = await pipeline.previewPayload({ ...options(dir), redactPaths: true, hashKey: "k".repeat(32) });
    expect(preview.payload.findings[0]!.location!.file).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it("keeps a finding's fingerprint when SAST confirms a DAST-only finding later", async () => {
    const dir = await tempDir();
    await writeFile(
      join(dir, "app.js"),
      'app.get("/products", (req, res) => {\n  db.query("SELECT " + req.query.search);\n});\n',
    );
    const dastFinding = new Finding({
      findingId: "d1",
      engine: "DAST",
      vulnerabilityType: "sql-injection",
      severity: "critical",
      message: "ZAP",
      location: { url: "http://localhost:3100/products", param: "search" },
    });
    const sastFinding = new Finding({ ...sqli().toJSON(), location: { file: "app.js", line: 2 } });
    const store = new FindingsStore(dir);

    // First upload: only DAST has results (like the live test, where SAST found nothing).
    const first = new ScanPipeline([new FixedEngine("SAST", []), new FixedEngine("DAST", [dastFinding])], store);
    await first.performStaticScan(dir);
    await first.performDynamicScan("http://localhost:3100/");
    const before = await first.previewPayload(options(dir));

    // Second upload: SAST now finds the same bug, so it is merged with the DAST finding.
    const second = new ScanPipeline([new FixedEngine("SAST", [sastFinding])], store);
    await second.performStaticScan(dir);
    const after = await second.previewPayload(options(dir));

    expect(before.payload.findings.map((f) => f.reportingEngines)).toEqual([["DAST"]]);
    expect(after.payload.findings.map((f) => f.reportingEngines)).toEqual([["SAST", "DAST"]]);
    expect(after.payload.findings[0]!.fingerprint).toBe(before.payload.findings[0]!.fingerprint);
  });

  it("asks for a scan when nothing is stored", async () => {
    const dir = await tempDir();
    const pipeline = new ScanPipeline([], new FindingsStore(dir));
    await expect(pipeline.previewPayload(options(dir))).rejects.toThrow(InvalidInputError);
  });
});
