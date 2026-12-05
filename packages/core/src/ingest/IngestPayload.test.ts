import { describe, expect, it } from "vitest";
import type { AnonymizedFinding } from "../anonymizer/Anonymizer.js";
import { IngestPayloadBuilder, type ScanInfo } from "./IngestPayload.js";

const scan: ScanInfo = {
  startedAt: "2026-12-04T10:00:00.000Z",
  finishedAt: "2026-12-04T10:01:12.000Z",
  source: "mcp",
  scope: "full",
  engines: ["DAST", "SAST"],
  incompleteEngines: [],
  scannerVersion: "0.1.0",
  durationsMs: { SAST: 2710, DAST: 69000 },
};

function anonymized(fingerprint: string, overrides: Partial<AnonymizedFinding> = {}): AnonymizedFinding {
  return {
    fingerprint: fingerprint.repeat(64),
    vulnerabilityType: "sql-injection",
    severity: "high",
    reportingEngines: ["SAST"],
    confidenceScore: 0.8,
    cwe: "CWE-89",
    owasp: ["A03:2021", "A05:2025"],
    ruleIds: ["aegiscode.javascript.sql-injection.tainted-query"],
    location: { file: "src/db.js", line: 4 },
    ...overrides,
  };
}

describe("IngestPayloadBuilder (contract revision 1.1)", () => {
  const builder = new IngestPayloadBuilder();

  it("builds exactly the fields of the contract", () => {
    const { payload, warnings } = builder.build([anonymized("a")], scan);

    expect(warnings).toEqual([]);
    expect(payload).toEqual({
      schemaVersion: "1.0",
      submissionId: expect.stringMatching(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/),
      scan: { ...scan, engines: ["SAST", "DAST"] },
      findings: [
        {
          fingerprint: "a".repeat(64),
          vulnerabilityType: "sql-injection",
          severity: "high",
          reportingEngines: ["SAST"],
          confidenceScore: 0.8,
          cwe: "CWE-89",
          location: { file: "src/db.js", line: 4 },
          ruleIds: ["aegiscode.javascript.sql-injection.tainted-query"],
          owasp: ["A03:2021", "A05:2025"],
        },
      ],
    });
  });

  it("gives the same submissionId to the same results and a new one to a new scan", () => {
    const first = builder.build([anonymized("a")], scan).payload;
    const again = builder.build([anonymized("a")], scan).payload;
    const nextScan = builder.build([anonymized("a")], { ...scan, startedAt: "2026-12-04T11:00:00.000Z" }).payload;
    expect(again.submissionId).toBe(first.submissionId);
    expect(nextScan.submissionId).not.toBe(first.submissionId);
    expect(IngestPayloadBuilder.previewId(again)).toBe(IngestPayloadBuilder.previewId(first));
    expect(IngestPayloadBuilder.previewId(nextScan)).not.toBe(IngestPayloadBuilder.previewId(first));
  });

  it("merges findings with the same fingerprint, because the platform needs unique ones", () => {
    const { payload } = builder.build(
      [
        anonymized("a"),
        anonymized("a", { severity: "critical", reportingEngines: ["DAST"], confidenceScore: 0.6, ruleIds: ["zap-40018"] }),
      ],
      scan,
    );
    expect(payload.findings).toEqual([
      expect.objectContaining({
        severity: "critical",
        reportingEngines: ["SAST", "DAST"],
        confidenceScore: 0.8,
        ruleIds: ["aegiscode.javascript.sql-injection.tainted-query", "zap-40018"],
      }),
    ]);
  });

  it("sends an empty list when nothing was found (UC-04 A2)", () => {
    expect(builder.build([], scan).payload.findings).toEqual([]);
  });

  it("leaves out engines, incomplete engines and durations of engines that did not run", () => {
    const { payload } = builder.build(
      [anonymized("a", { reportingEngines: ["SAST", "IAST"] }), anonymized("b", { reportingEngines: ["IAST"] })],
      { ...scan, engines: ["SAST"], incompleteEngines: ["SAST", "IAST"], durationsMs: { SAST: 1, IAST: 2 } },
    );
    expect(payload.findings.map((f) => f.reportingEngines)).toEqual([["SAST"]]);
    expect(payload.scan).toMatchObject({ engines: ["SAST"], incompleteEngines: ["SAST"], durationsMs: { SAST: 1 } });
  });

  it("leaves out empty optional fields", () => {
    const { payload } = builder.build(
      [anonymized("a", { cwe: undefined, owasp: undefined, ruleIds: [], location: undefined })],
      { ...scan, durationsMs: undefined },
    );
    expect(Object.keys(payload.findings[0]!)).toEqual([
      "fingerprint",
      "vulnerabilityType",
      "severity",
      "reportingEngines",
      "confidenceScore",
    ]);
    expect(payload.scan).not.toHaveProperty("durationsMs");
    expect(payload.scan).not.toHaveProperty("commit");
  });

  it("rejects values the platform would refuse", () => {
    expect(() => builder.build([], { ...scan, scannerVersion: "@aegiscode/mcp-server 0.1.0" })).toThrow();
    expect(() => builder.build([], { ...scan, commit: "9ad3f91" })).toThrow(/full lowercase git commit/);
    expect(builder.build([], { ...scan, commit: "a".repeat(40) }).payload.scan.commit).toBe("a".repeat(40));
  });
});
