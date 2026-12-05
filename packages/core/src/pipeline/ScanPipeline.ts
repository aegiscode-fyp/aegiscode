import { stat } from "node:fs/promises";
import { resolve } from "node:path";
import type { CorrelatedFinding } from "../correlation/CorrelatedFinding.js";
import { CorrelationEngine } from "../correlation/CorrelationEngine.js";
import { RouteIndex } from "../correlation/RouteIndex.js";
import type { EngineType } from "../domain/EngineType.js";
import type { Finding } from "../domain/Finding.js";
import { type Severity, severityRank } from "../domain/Severity.js";
import type { ScanEngine, ScanOptions } from "../engines/ScanEngine.js";
import { DependencyError, InvalidInputError } from "../errors.js";
import type { FindingsStore } from "../store/FindingsStore.js";
import { TargetPolicy } from "./TargetPolicy.js";

/** The outcome of one engine run. */
export interface ScanResult {
  engine: EngineType;
  target: string;
  /** ISO 8601 time the scan started. */
  startedAt: string;
  durationMs: number;
  findings: Finding[];
  /** The scan finished but may be incomplete; agents must see this (NFR-11). */
  warnings: string[];
}

export interface DynamicScanOptions {
  /** Scan a target outside this computer and private networks. Only for apps the user owns. */
  allowRemoteTarget?: boolean;
  /** Paths on the target (e.g. "/products?search=a") to request before crawling. */
  paths?: string[];
}

export interface CorrelatedFindingsFilter {
  /** Only findings this engine reported (alone or with others). */
  engine?: EngineType;
  minSeverity?: Severity;
}

export interface CorrelatedFindings {
  /** Engine findings read from the store, before merging. */
  engineFindings: number;
  /** Merged findings that match the filter, most severe first. */
  findings: CorrelatedFinding[];
}

/** More seed paths than this is not a targeted scan any more. */
const MAX_SEED_PATHS = 50;

/**
 * SRS class ScanPipeline: the single place every interface (MCP server, CLI,
 * VS Code, GitHub Action) runs scans through. Engines are injected, so the
 * pipeline never depends on Semgrep or ZAP directly.
 */
export class ScanPipeline {
  private readonly engines = new Map<EngineType, ScanEngine>();

  constructor(
    engines: readonly ScanEngine[],
    private readonly store?: FindingsStore,
    private readonly correlation: CorrelationEngine = new CorrelationEngine(),
  ) {
    for (const engine of engines) {
      if (this.engines.has(engine.engineType)) {
        throw new Error(`Two engines registered for ${engine.engineType}`);
      }
      this.engines.set(engine.engineType, engine);
    }
  }

  /** Engines installed in this build, e.g. ["SAST", "DAST"]. */
  availableEngines(): EngineType[] {
    return [...this.engines.keys()];
  }

  /** SRS performStaticScan(path). */
  async performStaticScan(path: string): Promise<ScanResult> {
    return this.runScan("SAST", await this.validatePath(path));
  }

  /** SRS performDynamicScan(targetUrl). */
  async performDynamicScan(targetUrl: string, options: DynamicScanOptions = {}): Promise<ScanResult> {
    const target = this.validateUrl(targetUrl, options.allowRemoteTarget ?? false);
    return this.runScan("DAST", target, { seedUrls: this.seedUrls(target, options.paths ?? []) });
  }

  /** SRS runScan(engine, target): run one engine and keep its results locally. */
  async runScan(engineType: EngineType, target: string, options: ScanOptions = {}): Promise<ScanResult> {
    const engine = this.engines.get(engineType);
    if (!engine) {
      throw new DependencyError(`The ${engineType} engine is not available in this version of AegisCode.`);
    }
    await engine.checkPrerequisites();
    const started = new Date();
    const { findings, warnings } = await engine.scan(target, options);
    const result: ScanResult = {
      engine: engineType,
      target,
      startedAt: started.toISOString(),
      durationMs: Date.now() - started.getTime(),
      findings,
      warnings,
    };
    await this.store?.save(result);
    return result;
  }

  /**
   * UC-04 steps 1-4: the latest stored results of every engine, correlated and deduplicated.
   * Route handlers are read from the files SAST reported, only when a DAST finding on a URL
   * parameter could match them.
   */
  async getCorrelatedFindings(filter: CorrelatedFindingsFilter = {}): Promise<CorrelatedFindings> {
    const scans = (await this.store?.getScans()) ?? [];
    const findings = scans.flatMap((scan) => scan.findings);
    const sast = scans.find((scan) => scan.engine === "SAST");
    const files = sast?.findings.flatMap((finding) => (finding.location.file ? [finding.location.file] : [])) ?? [];
    const needsRoutes = findings.some((finding) => finding.location.url && finding.location.param);
    const routes = sast && needsRoutes && files.length > 0 ? await RouteIndex.build(sast.target, files) : RouteIndex.empty;

    let correlated = this.correlation.correlate(findings, routes);
    if (filter.engine) {
      const engine = filter.engine;
      correlated = correlated.filter((finding) => finding.reportingEngines.includes(engine));
    }
    if (filter.minSeverity) {
      const min = severityRank(filter.minSeverity);
      correlated = correlated.filter((finding) => severityRank(finding.severity) >= min);
    }
    return { engineFindings: findings.length, findings: correlated };
  }

  /** SRS validatePath(path): the path must exist. Returns it as an absolute path. */
  async validatePath(path: string): Promise<string> {
    const absolute = resolve(path);
    try {
      await stat(absolute);
    } catch {
      throw new InvalidInputError(`Path does not exist: ${path}`);
    }
    return absolute;
  }

  /**
   * Only http(s) URLs can be scanned dynamically, and only local or private targets unless
   * allowRemoteTarget is set (TargetPolicy).
   */
  validateUrl(targetUrl: string, allowRemoteTarget = false): string {
    let url: URL;
    try {
      url = new URL(targetUrl);
    } catch {
      throw new InvalidInputError(`Not a valid URL: ${targetUrl}`);
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new InvalidInputError(`Only http:// and https:// targets can be scanned: ${targetUrl}`);
    }
    if (url.username || url.password) {
      throw new InvalidInputError("Remove the user name and password from the target URL.");
    }
    if (!allowRemoteTarget && !TargetPolicy.isLocalOrPrivate(url.hostname)) {
      throw new InvalidInputError(
        `${url.hostname} is not on this computer or a private network. Dynamic scans send real attacks, so ` +
          "only scan apps you own; set allowRemoteTarget to scan it anyway.",
      );
    }
    return url.toString();
  }

  /** Turns seed paths into absolute URLs on the target. Other hosts are refused. */
  private seedUrls(target: string, paths: readonly string[]): string[] {
    if (paths.length > MAX_SEED_PATHS) {
      throw new InvalidInputError(`At most ${MAX_SEED_PATHS} paths can be given; got ${paths.length}.`);
    }
    const origin = new URL(target).origin;
    return paths.map((path) => {
      let url: URL;
      try {
        url = new URL(path, target);
      } catch {
        throw new InvalidInputError(`Not a valid path: ${path}`);
      }
      if (url.origin !== origin) {
        throw new InvalidInputError(`Path ${path} is not on the target ${origin}.`);
      }
      return url.toString();
    });
  }
}
