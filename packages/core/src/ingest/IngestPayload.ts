import { createHash } from "node:crypto";
import type { AnonymizedFinding, AnonymizedLocation } from "../anonymizer/Anonymizer.js";
import { ENGINE_TYPES, type EngineType } from "../domain/EngineType.js";
import { type Severity, severityRank } from "../domain/Severity.js";

/** Where the scan was started; the platform's `scan.source`. */
export type ScanSource = "cli" | "ci" | "vscode" | "mcp";

/** "full": the whole project was scanned; only a full scan can mark findings fixed. */
export type ScanScope = "full" | "partial";

export interface ScanInfo {
  startedAt: string;
  finishedAt: string;
  source: ScanSource;
  scope: ScanScope;
  /** Engines that ran; a finding is only closed on the platform by a full run of all its engines. */
  engines: EngineType[];
  /** Engines whose run ended with warnings: they never cause a finding to be marked fixed. */
  incompleteEngines: EngineType[];
  scannerVersion: string;
  /** Full git commit id (40 or 64 lowercase hex). */
  commit?: string;
  durationsMs?: Partial<Record<EngineType, number>>;
}

/** One finding in ingest contract revision 1.1. */
export interface IngestFinding {
  fingerprint: string;
  vulnerabilityType: string;
  severity: Severity;
  reportingEngines: EngineType[];
  confidenceScore?: number;
  cwe?: string;
  location?: AnonymizedLocation;
  ruleIds?: string[];
  owasp?: string[];
}

/** The request body of POST /api/v1/ingest: schemaVersion "1.0", contract revision 1.1. */
export interface IngestPayload {
  schemaVersion: "1.0";
  /** UUID; the same payload always has the same id, so a retry is never stored twice. */
  submissionId: string;
  scan: ScanInfo;
  findings: IngestFinding[];
}

export const INGEST_LIMITS = { maxFindings: 10_000, maxBytes: 5 * 1024 * 1024, maxDurationMs: 86_400_000 } as const;

const SCANNER_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]{0,31}$/;
const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/** Builds the ingest payload (contract revision 1.1) from anonymized findings. */
export class IngestPayloadBuilder {
  build(findings: readonly AnonymizedFinding[], scan: ScanInfo): { payload: IngestPayload; warnings: string[] } {
    const warnings: string[] = [];
    const engines = ENGINE_TYPES.filter((engine) => scan.engines.includes(engine));
    if (engines.length === 0) throw new Error("A payload needs at least one engine that ran.");
    if (!SCANNER_VERSION.test(scan.scannerVersion)) throw new Error(`Invalid scanner version: ${scan.scannerVersion}`);
    if (scan.commit !== undefined && !COMMIT.test(scan.commit)) {
      throw new Error("commit must be the full lowercase git commit id (40 or 64 hex characters).");
    }
    const incomplete = new Set(scan.incompleteEngines.filter((engine) => engines.includes(engine)));

    // The platform requires unique fingerprints: merge findings that ended up with the same one.
    const byFingerprint = new Map<string, IngestFinding>();
    for (const finding of findings) {
      const reportingEngines = finding.reportingEngines.filter((engine) => engines.includes(engine));
      if (reportingEngines.length === 0) continue;
      const entry: IngestFinding = {
        fingerprint: finding.fingerprint,
        vulnerabilityType: finding.vulnerabilityType,
        severity: finding.severity,
        reportingEngines,
        confidenceScore: finding.confidenceScore,
        ...(finding.cwe ? { cwe: finding.cwe } : {}),
        ...(finding.location ? { location: { ...finding.location } } : {}),
        ...(finding.ruleIds.length > 0 ? { ruleIds: [...finding.ruleIds] } : {}),
        ...(finding.owasp ? { owasp: [...finding.owasp] } : {}),
      };
      const existing = byFingerprint.get(entry.fingerprint);
      byFingerprint.set(entry.fingerprint, existing ? merge(existing, entry) : entry);
    }

    let list = [...byFingerprint.values()].sort(
      (a, b) => severityRank(b.severity) - severityRank(a.severity) || a.fingerprint.localeCompare(b.fingerprint),
    );
    if (list.length > INGEST_LIMITS.maxFindings) {
      warnings.push(
        `Only the ${INGEST_LIMITS.maxFindings} most severe of ${list.length} findings are sent (platform limit), ` +
          "so this upload marks nothing as fixed.",
      );
      list = list.slice(0, INGEST_LIMITS.maxFindings);
      for (const engine of engines) incomplete.add(engine);
    }

    const durations = Object.entries(scan.durationsMs ?? {}).filter(([engine]) =>
      engines.includes(engine as EngineType),
    );
    const scanOut: ScanInfo = {
      startedAt: scan.startedAt,
      finishedAt: scan.finishedAt,
      source: scan.source,
      scope: scan.scope,
      engines,
      incompleteEngines: engines.filter((engine) => incomplete.has(engine)),
      scannerVersion: scan.scannerVersion,
      ...(scan.commit ? { commit: scan.commit } : {}),
      ...(durations.length > 0
        ? {
            durationsMs: Object.fromEntries(
              durations.map(([engine, ms]) => [engine, Math.min(Math.max(0, Math.round(ms ?? 0)), INGEST_LIMITS.maxDurationMs)]),
            ),
          }
        : {}),
    };
    const body = { scan: scanOut, findings: list };
    return { payload: { schemaVersion: "1.0", submissionId: submissionIdOf(body), ...body }, warnings };
  }

  /** The exact bytes that are sent. */
  static serialize(payload: IngestPayload): string {
    return JSON.stringify(payload);
  }

  /** Identifies one previewed payload: the upload is refused if the payload changed since. */
  static previewId(payload: IngestPayload): string {
    return createHash("sha256").update(IngestPayloadBuilder.serialize(payload)).digest("hex").slice(0, 16);
  }
}

/**
 * A UUID (RFC 9562 version 8) derived from the payload content. The platform answers a
 * repeated submissionId with the first result, so sending the same results again (a retry, or
 * a second upload without a new scan) never stores them twice, while every new scan (new
 * timestamps) gets a new id.
 */
function submissionIdOf(body: { scan: ScanInfo; findings: IngestFinding[] }): string {
  const bytes = createHash("sha256").update(`aegiscode-submission-v1\0${JSON.stringify(body)}`).digest().subarray(0, 16);
  bytes[6] = (bytes[6]! & 0x0f) | 0x80; // version 8
  bytes[8] = (bytes[8]! & 0x3f) | 0x80; // RFC 9562 variant
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function merge(a: IngestFinding, b: IngestFinding): IngestFinding {
  const ruleIds = [...new Set([...(a.ruleIds ?? []), ...(b.ruleIds ?? [])])].slice(0, 10);
  return {
    ...a,
    severity: severityRank(b.severity) > severityRank(a.severity) ? b.severity : a.severity,
    reportingEngines: ENGINE_TYPES.filter((e) => a.reportingEngines.includes(e) || b.reportingEngines.includes(e)),
    confidenceScore: Math.max(a.confidenceScore ?? 0, b.confidenceScore ?? 0),
    ...(ruleIds.length > 0 ? { ruleIds } : {}),
  };
}
