import { ENGINE_TYPES } from "../domain/EngineType.js";
import type { Finding } from "../domain/Finding.js";
import { severityRank } from "../domain/Severity.js";
import { CorrelatedFinding, type MatchRule } from "./CorrelatedFinding.js";
import { RouteIndex } from "./RouteIndex.js";

/**
 * SRS class CorrelationEngine (UC-04 steps 1-4, FR-07, FR-08, NFR-22). Deterministic,
 * rule-based, no machine learning. Two findings are the same vulnerability when they have
 * the same vulnerabilityType and:
 *
 * - same-location: the same file and line (e.g. SAST and IAST, or two SAST rules), or the
 *   same URL and parameter (e.g. ZAP's reflected and persistent XSS rules); or
 * - route-handler: one is a DAST finding on a URL parameter, the other a code finding inside
 *   the handler of that route, and the handler's code mentions the parameter (DFD 2.2:
 *   "correlated by path and sink").
 *
 * The result does not depend on the order of the input.
 */
export class CorrelationEngine {
  /** SRS matchRules. */
  readonly matchRules: readonly MatchRule[] = ["same-location", "route-handler"];

  /** SRS correlate(f): group overlapping findings into correlated findings, most severe first. */
  correlate(findings: readonly Finding[], routes: RouteIndex = RouteIndex.empty): CorrelatedFinding[] {
    const items = this.uniqueSorted(findings);
    const groups = new UnionFind(items.length);
    const edges: { a: number; b: number; rule: MatchRule }[] = [];
    const join = (a: number, b: number, rule: MatchRule) => {
      if (a !== b) {
        groups.union(a, b);
        edges.push({ a, b, rule });
      }
    };

    // same-location: everything with the same key joins the first finding that had it.
    const firstAt = new Map<string, number>();
    items.forEach((finding, index) => {
      for (const key of locationKeys(finding)) {
        const first = firstAt.get(key);
        if (first === undefined) firstAt.set(key, index);
        else join(first, index, "same-location");
      }
    });

    // route-handler: DAST URL + parameter -> code findings in that route's handler.
    if (routes.handlers.length > 0) {
      items.forEach((finding, index) => {
        for (const match of this.routeMatches(finding, items, routes)) join(index, match, "route-handler");
      });
    }

    const byRoot = new Map<number, CorrelatedFinding>();
    items.forEach((finding, index) => {
      const root = groups.find(index);
      const group = byRoot.get(root);
      if (group) group.addSource(finding);
      else byRoot.set(root, new CorrelatedFinding(finding));
    });
    // Adding a source again only records the rule that joined it.
    for (const edge of edges) byRoot.get(groups.find(edge.a))!.addSource(items[edge.b]!, edge.rule);

    const result = [...byRoot.values()];
    return result.sort(
      (a, b) =>
        severityRank(b.severity) - severityRank(a.severity) ||
        b.confidenceScore - a.confidenceScore ||
        a.location.localeCompare(b.location) ||
        a.correlationId.localeCompare(b.correlationId),
    );
  }

  /** SRS isDuplicate(a, b): would correlate() merge these two findings directly? */
  isDuplicate(a: Finding, b: Finding, routes: RouteIndex = RouteIndex.empty): boolean {
    if (a.vulnerabilityType !== b.vulnerabilityType) return false;
    const keys = new Set(locationKeys(a));
    if (locationKeys(b).some((key) => keys.has(key))) return true;
    return this.routeMatches(a, [b], routes).length > 0 || this.routeMatches(b, [a], routes).length > 0;
  }

  /** Indexes of code findings that the DAST finding's route handler contains. */
  private routeMatches(finding: Finding, items: readonly Finding[], routes: RouteIndex): number[] {
    const { url, param, file } = finding.location;
    if (!url || !param || file !== undefined) return [];
    let path: string;
    try {
      path = new URL(url).pathname;
    } catch {
      return [];
    }
    const handlers = routes.handlersFor(path).filter((handler) => handler.words.has(param));
    const matches: number[] = [];
    const files = new Set<string>();
    items.forEach((other, index) => {
      const at = other.location;
      if (other.vulnerabilityType !== finding.vulnerabilityType || at.file === undefined || at.line === undefined) {
        return;
      }
      const line = at.line;
      if (handlers.some((h) => h.file === at.file && line >= h.startLine && line <= h.endLine)) {
        matches.push(index);
        files.add(at.file);
      }
    });
    // Two files serving the same route path (e.g. two apps in one repo): not sure which one, so no match.
    return files.size === 1 ? matches : [];
  }

  /** One copy of each finding, in a fixed order, so the output never depends on input order. */
  private uniqueSorted(findings: readonly Finding[]): Finding[] {
    const unique = new Map<string, Finding>();
    for (const finding of findings) unique.set(`${finding.engine}:${finding.findingId}`, finding);
    return [...unique.values()].sort(
      (a, b) => ENGINE_TYPES.indexOf(a.engine) - ENGINE_TYPES.indexOf(b.engine) || a.findingId.localeCompare(b.findingId),
    );
  }
}

/** Keys under which two findings of the same type are at the same place. */
function locationKeys(finding: Finding): string[] {
  const { file, line, url, param } = finding.location;
  const keys: string[] = [];
  if (file !== undefined && line !== undefined) keys.push(`${finding.vulnerabilityType}\0file\0${file}\0${line}`);
  if (url !== undefined && param !== undefined) keys.push(`${finding.vulnerabilityType}\0url\0${url}\0${param}`);
  return keys;
}

class UnionFind {
  private readonly parent: number[];

  constructor(size: number) {
    this.parent = Array.from({ length: size }, (_, i) => i);
  }

  find(i: number): number {
    while (this.parent[i] !== i) {
      this.parent[i] = this.parent[this.parent[i]!]!;
      i = this.parent[i]!;
    }
    return i;
  }

  /** The smaller index stays the root, so groups are the same for any join order. */
  union(a: number, b: number): void {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra !== rb) {
      if (ra < rb) this.parent[rb] = ra;
      else this.parent[ra] = rb;
    }
  }
}
