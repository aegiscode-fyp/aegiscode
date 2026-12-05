import { createHash } from "node:crypto";
import { ENGINE_TYPES, type EngineType } from "../domain/EngineType.js";
import type { Confidence, Finding, FindingLocation, FindingProps } from "../domain/Finding.js";
import { type Severity, severityRank } from "../domain/Severity.js";

/** Which deterministic rule joined two findings (NFR-22). */
export type MatchRule = "same-location" | "route-handler";

/** Plain data of a correlated finding, as stored and returned to agents. */
export interface CorrelatedFindingProps {
  /** Hash of the merged findings' ids; changes when the set of findings changes. */
  correlationId: string;
  vulnerabilityType: string;
  /** The most severe of the merged findings. */
  severity: Severity;
  /** 0-1, higher when more engines agree. */
  confidenceScore: number;
  reportingEngines: EngineType[];
  message: string;
  /** Code locations first (file, line), then URLs. */
  locations: FindingLocation[];
  ruleIds: string[];
  cwe?: string;
  /** OWASP Top 10 codes of the sources, at most one per edition, e.g. ["A03:2021", "A05:2025"]. */
  owasp?: string[];
  /** Empty when the finding was reported once and nothing was merged. */
  matchedBy: MatchRule[];
  /** The engine findings merged into this one. */
  sources: FindingProps[];
}

/** Score of one engine finding from the engine's own confidence. */
const CONFIDENCE_VALUE: Record<Confidence, number> = { low: 0.4, medium: 0.6, high: 0.8 };
const UNKNOWN_CONFIDENCE = 0.5;
const MAX_SCORE = 0.99;

/**
 * SRS class CorrelatedFinding: one vulnerability, possibly reported by several engines.
 * Built by the CorrelationEngine from one or more engine findings (addSource()).
 */
export class CorrelatedFinding {
  private readonly sourceList: Finding[];
  private readonly rules = new Set<MatchRule>();

  constructor(first: Finding) {
    this.sourceList = [first];
  }

  /**
   * SRS addSource(f): merge another engine finding of the same vulnerability. `rule` records
   * which correlation rule joined it; adding a finding again only records the rule.
   */
  addSource(finding: Finding, rule?: MatchRule): void {
    if (finding.vulnerabilityType !== this.vulnerabilityType) {
      throw new Error(`Cannot merge ${finding.vulnerabilityType} into ${this.vulnerabilityType}`);
    }
    if (!this.sourceList.some((source) => source.engine === finding.engine && source.findingId === finding.findingId)) {
      this.sourceList.push(finding);
    }
    if (rule) this.rules.add(rule);
  }

  get sources(): readonly Finding[] {
    return this.sourceList;
  }

  get vulnerabilityType(): string {
    return this.sourceList[0]!.vulnerabilityType;
  }

  get severity(): Severity {
    return this.sourceList.reduce<Severity>(
      (worst, source) => (severityRank(source.severity) > severityRank(worst) ? source.severity : worst),
      this.sourceList[0]!.severity,
    );
  }

  get reportingEngines(): EngineType[] {
    return ENGINE_TYPES.filter((engine) => this.sourceList.some((source) => source.engine === engine));
  }

  /**
   * Each engine counts once, with its most confident finding. Independent engines that agree
   * raise the score: 1 - (1 - p1)(1 - p2)... e.g. SAST high (0.8) + DAST medium (0.6) = 0.92.
   */
  get confidenceScore(): number {
    let doubt = 1;
    for (const engine of this.reportingEngines) {
      const best = Math.max(
        ...this.sourceList
          .filter((source) => source.engine === engine)
          .map((source) => (source.confidence ? CONFIDENCE_VALUE[source.confidence] : UNKNOWN_CONFIDENCE)),
      );
      doubt *= 1 - best;
    }
    return Math.round(Math.min(1 - doubt, MAX_SCORE) * 100) / 100;
  }

  get locations(): FindingLocation[] {
    const seen = new Set<string>();
    const unique: FindingLocation[] = [];
    for (const source of this.ordered()) {
      const location = source.location;
      const key = `${location.file}|${location.line}|${location.url}|${location.param}`;
      if (seen.has(key)) continue;
      seen.add(key);
      unique.push({ ...location });
    }
    return unique;
  }

  /** SRS location: the main place to fix, e.g. "src/db.js:12" or "http://.../products (parameter "q")". */
  get location(): string {
    const first = this.locations[0] ?? {};
    if (first.file) return `${first.file}:${first.line ?? "?"}`;
    if (first.url) return first.param ? `${first.url} (parameter "${first.param}")` : first.url;
    return "unknown location";
  }

  get correlationId(): string {
    const ids = this.sourceList.map((source) => `${source.engine}:${source.findingId}`).sort();
    return createHash("sha256").update(ids.join("\0")).digest("hex").slice(0, 16);
  }

  toJSON(): CorrelatedFindingProps {
    const ordered = this.ordered();
    return {
      correlationId: this.correlationId,
      vulnerabilityType: this.vulnerabilityType,
      severity: this.severity,
      confidenceScore: this.confidenceScore,
      reportingEngines: this.reportingEngines,
      message: ordered[0]!.message,
      locations: this.locations,
      ruleIds: [...new Set(ordered.flatMap((source) => (source.ruleId ? [source.ruleId] : [])))],
      cwe: ordered.find((source) => source.cwe)?.cwe,
      owasp: owaspOf(ordered),
      matchedBy: [...this.rules].sort(),
      sources: ordered.map((source) => source.toJSON()),
    };
  }

  /**
   * Findings with a code location first (their message says how to fix the code), then
   * the more severe, then by engine and id so the order never depends on input order.
   */
  private ordered(): Finding[] {
    return [...this.sourceList].sort(
      (a, b) =>
        Number(b.location.file !== undefined) - Number(a.location.file !== undefined) ||
        severityRank(b.severity) - severityRank(a.severity) ||
        ENGINE_TYPES.indexOf(a.engine) - ENGINE_TYPES.indexOf(b.engine) ||
        a.findingId.localeCompare(b.findingId),
    );
  }
}

/** The first code per edition (2021, 2025) in source order; undefined when there is none. */
function owaspOf(sources: readonly Finding[]): string[] | undefined {
  const byEdition = new Map<string, string>();
  for (const code of sources.flatMap((source) => source.owasp ?? [])) {
    const edition = code.slice(-4);
    if (!byEdition.has(edition)) byEdition.set(edition, code);
  }
  return byEdition.size > 0 ? [...byEdition.values()].sort((a, b) => a.slice(-4).localeCompare(b.slice(-4))) : undefined;
}

