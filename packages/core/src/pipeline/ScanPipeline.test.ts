import { mkdtemp, writeFile } from "node:fs/promises";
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
