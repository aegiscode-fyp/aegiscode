import {
  type CorrelatedFinding,
  ENGINE_TYPES,
  type Finding,
  SEVERITIES,
  type Severity,
  severityRank,
} from "@aegiscode/core";
import { z } from "zod";

const LocationSchema = z.object({
  file: z.string().optional().describe("Project-relative path"),
  line: z.number().int().optional(),
  column: z.number().int().optional(),
  url: z.string().optional(),
  param: z.string().optional(),
});

/** The JSON shape of one finding, as returned to agents (NFR-15). */
export const FindingSchema = z.object({
  findingId: z.string(),
  engine: z.enum(ENGINE_TYPES),
  vulnerabilityType: z.string().describe('e.g. "sql-injection", "xss", "hardcoded-secret"'),
  severity: z.enum(SEVERITIES),
  message: z.string().describe("What is wrong and how to fix it"),
  location: LocationSchema,
  ruleId: z.string().optional(),
  cwe: z.string().optional(),
  confidence: z.enum(["low", "medium", "high"]).optional().describe("The engine's own confidence"),
  owasp: z.array(z.string()).optional(),
});

/** One vulnerability after correlation: the findings of all engines that reported it (FR-08). */
export const CorrelatedFindingSchema = z.object({
  correlationId: z.string(),
  vulnerabilityType: z.string(),
  severity: z.enum(SEVERITIES).describe("The most severe of the merged findings"),
  confidenceScore: z.number().min(0).max(1).describe("Higher when more engines agree"),
  reportingEngines: z.array(z.enum(ENGINE_TYPES)),
  message: z.string().describe("What is wrong and how to fix it"),
  locations: z.array(LocationSchema).describe("Code locations first, then URLs"),
  ruleIds: z.array(z.string()),
  cwe: z.string().optional(),
  owasp: z.array(z.string()).optional().describe('OWASP Top 10 codes, e.g. ["A03:2021", "A05:2025"]'),
  matchedBy: z
    .array(z.enum(["same-location", "route-handler"]))
    .describe("Rules that merged the findings; empty when only one finding was reported"),
});

export type CorrelatedFindingJson = z.infer<typeof CorrelatedFindingSchema>;

export type FindingJson = z.infer<typeof FindingSchema>;

export function mostSevereFirst(findings: readonly Finding[]): FindingJson[] {
  return [...findings]
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity))
    .map((finding) => finding.toJSON());
}

/** The agent-facing shape; the merged engine findings are left out to keep replies short. */
export function correlatedJson(finding: CorrelatedFinding): CorrelatedFindingJson {
  const { sources: _sources, ...json } = finding.toJSON();
  return json;
}

export function countBySeverity(findings: readonly { severity: Severity }[]): Record<Severity, number> {
  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, 0])) as Record<Severity, number>;
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}

/** e.g. "1 critical, 2 high" (most severe first, zero counts left out). */
export function describeCounts(counts: Record<Severity, number>): string {
  return [...SEVERITIES]
    .reverse()
    .filter((severity) => counts[severity] > 0)
    .map((severity) => `${counts[severity]} ${severity}`)
    .join(", ");
}

/** One chat line per finding, e.g. "- [high] sql-injection at src/db.js:12 - SQL query is built ...". */
export function describeFindings(findings: readonly FindingJson[], max = 10): string[] {
  const lines = findings.slice(0, max).map((finding) => {
    const where = finding.location.file
      ? `${finding.location.file}:${finding.location.line ?? "?"}`
      : finding.location.url
        ? `${finding.location.url}${finding.location.param ? ` (parameter "${finding.location.param}")` : ""}`
        : "unknown location";
    const summary = finding.message.split(/(?<=\.)\s/)[0];
    return `- [${finding.severity}] ${finding.vulnerabilityType} at ${where} - ${summary}`;
  });
  if (findings.length > max) lines.push(`- ...and ${findings.length - max} more`);
  return lines;
}

/**
 * One chat line per correlated finding, e.g.
 * "- [critical] sql-injection at src/db.js:12, http://localhost:3000/products (parameter "q")
 *    [SAST+DAST, confidence 0.92] - SQL query is built ..."
 */
export function describeCorrelated(findings: readonly CorrelatedFindingJson[], max = 10): string[] {
  const lines = findings.slice(0, max).map((finding) => {
    const where = finding.locations.map(describeLocation).join(", ") || "unknown location";
    const engines = `${finding.reportingEngines.join("+")}, confidence ${finding.confidenceScore.toFixed(2)}`;
    const summary = finding.message.split(/(?<=\.)\s/)[0];
    return `- [${finding.severity}] ${finding.vulnerabilityType} at ${where} [${engines}] - ${summary}`;
  });
  if (findings.length > max) lines.push(`- ...and ${findings.length - max} more`);
  return lines;
}

function describeLocation(location: z.infer<typeof LocationSchema>): string {
  if (location.file) return `${location.file}:${location.line ?? "?"}`;
  if (location.url) return location.param ? `${location.url} (parameter "${location.param}")` : location.url;
  return "unknown location";
}
