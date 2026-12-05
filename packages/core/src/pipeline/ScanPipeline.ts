import { stat } from "node:fs/promises";
import { dirname, relative, resolve, sep } from "node:path";
import { type AnonymizedFinding, Anonymizer, type EndpointMode } from "../anonymizer/Anonymizer.js";
import { SourceLines } from "../anonymizer/SourceLines.js";
import type { CorrelatedFinding } from "../correlation/CorrelatedFinding.js";
import { CorrelationEngine } from "../correlation/CorrelationEngine.js";
import { RouteIndex } from "../correlation/RouteIndex.js";
import type { EngineType } from "../domain/EngineType.js";
import { Finding } from "../domain/Finding.js";
import { type Severity, severityRank } from "../domain/Severity.js";
import type { ScanEngine, ScanOptions } from "../engines/ScanEngine.js";
import { DependencyError, InvalidInputError } from "../errors.js";
import type { IngestClient, IngestReceipt } from "../ingest/IngestClient.js";
import { type IngestPayload, IngestPayloadBuilder, type ScanScope, type ScanSource } from "../ingest/IngestPayload.js";
import type { FindingsStore, StoredScanResult } from "../store/FindingsStore.js";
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

export interface PayloadOptions {
  /** The project root; file paths are sent relative to it. */
  projectDir: string;
  source: ScanSource;
  scannerVersion: string;
  /** The project's secret for HMAC hashes (see loadPathKey); needed for redactPaths and hashed endpoints. */
  hashKey?: string;
  /** Strict mode: send the HMAC of each file path instead of the path. */
  redactPaths?: boolean;
  /** How URL paths and parameter names of dynamic findings are sent (default "none"). */
  endpoints?: EndpointMode;
  /** Full git commit id of the scanned code, e.g. GITHUB_SHA in CI. */
  commit?: string;
}

/** What would be sent, shown to the user before anything leaves the machine (FR-11). */
export interface PayloadPreview {
  /** The exact request body. */
  payload: IngestPayload;
  /** Must be passed back to send exactly this payload. */
  previewId: string;
  /** The anonymized findings, as in the payload. */
  findings: AnonymizedFinding[];
  warnings: string[];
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
    private readonly anonymizer: Anonymizer = new Anonymizer(),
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
    let correlated = await this.correlateScans(scans);
    if (filter.engine) {
      const engine = filter.engine;
      correlated = correlated.filter((finding) => finding.reportingEngines.includes(engine));
    }
    if (filter.minSeverity) {
      const min = severityRank(filter.minSeverity);
      correlated = correlated.filter((finding) => severityRank(finding.severity) >= min);
    }
    return { engineFindings: scans.reduce((n, scan) => n + scan.findings.length, 0), findings: correlated };
  }

  /**
   * SRS previewPayload (UC-04 steps 5-7, FR-10, FR-11): the anonymized payload of the latest
   * stored scan of each engine, exactly as it would be sent. Nothing is sent here.
   *
   * A SAST scan of a sub-folder or a single file is sent with scope "partial", so the platform
   * never marks findings outside it as fixed. An engine whose scan ended with warnings is
   * listed in incompleteEngines for the same reason.
   */
  async previewPayload(options: PayloadOptions): Promise<PayloadPreview> {
    const stored = (await this.store?.getScans()) ?? [];
    if (stored.length === 0) {
      throw new InvalidInputError("There are no scan results to send. Run scan_static or scan_dynamic first.");
    }
    const projectDir = resolve(options.projectDir);
    const warnings: string[] = [];
    let scope: ScanScope = "full";
    const scans: StoredScanResult[] = [];
    for (const scan of stored) {
      if (scan.engine !== "SAST" || resolve(scan.target) === projectDir) {
        scans.push(scan);
        continue;
      }
      scope = "partial";
      warnings.push(
        `The SAST results are from a scan of ${scan.target}, not the whole project, so they are sent as a partial ` +
          "scan and close no findings on the dashboard. Run scan_static on the project root for a full scan.",
      );
      scans.push(await this.projectRelative(scan, projectDir));
    }
    const incompleteEngines = scans
      .filter((scan) => scan.warnings === undefined || scan.warnings.length > 0)
      .map((scan) => scan.engine);
    if (incompleteEngines.length > 0) {
      warnings.push(
        `${incompleteEngines.join(" and ")} finished with warnings, so the dashboard will not mark findings of ` +
          `${incompleteEngines.length > 1 ? "these engines" : "this engine"} as fixed.`,
      );
    }

    const correlated = await this.correlateScans(scans, projectDir);
    const sast = scans.find((scan) => scan.engine === "SAST");
    const source = sast ? await SourceLines.load(projectDir, filesOf(sast)) : SourceLines.none;
    // All of the project's routes, so a finding's identity does not depend on which engine found it.
    const routes = await RouteIndex.buildForProject(projectDir);
    const findings = correlated.map((finding) =>
      this.anonymizer.anonymize(finding, {
        hashKey: options.hashKey,
        redactPaths: options.redactPaths,
        endpoints: options.endpoints,
        source,
        routes,
      }),
    );
    const startedAt = Math.min(...scans.map((scan) => Date.parse(scan.startedAt)));
    const finishedAt = Math.max(...scans.map((scan) => Date.parse(scan.startedAt) + Math.max(0, scan.durationMs)));
    const built = new IngestPayloadBuilder().build(findings, {
      startedAt: new Date(startedAt).toISOString(),
      finishedAt: new Date(finishedAt).toISOString(),
      source: options.source,
      scope,
      engines: scans.map((scan) => scan.engine),
      incompleteEngines,
      scannerVersion: options.scannerVersion,
      commit: options.commit,
      durationsMs: Object.fromEntries(scans.map((scan) => [scan.engine, scan.durationMs])),
    });
    return {
      payload: built.payload,
      previewId: IngestPayloadBuilder.previewId(built.payload),
      findings,
      warnings: [...warnings, ...built.warnings],
    };
  }

  /**
   * SRS transmit (UC-04 steps 8-10): send a previewed payload. A failure throws
   * UploadFailedError and leaves the stored results untouched (NFR-10).
   */
  async transmit(preview: PayloadPreview, client: IngestClient): Promise<IngestReceipt> {
    return client.send(preview.payload);
  }

  /** Rewrites the file paths of a sub-folder SAST scan so they are relative to the project root. */
  private async projectRelative(scan: StoredScanResult, projectDir: string): Promise<StoredScanResult> {
    let base = resolve(scan.target);
    try {
      if ((await stat(base)).isFile()) base = dirname(base);
    } catch {
      // The scanned folder is gone; keep the paths, the anonymizer drops what does not fit.
    }
    const findings = scan.findings.map((finding) => {
      if (finding.location.file === undefined) return finding;
      const path = relative(projectDir, resolve(base, finding.location.file)).split(sep).join("/");
      const file = path.startsWith("..") ? undefined : path;
      return new Finding({ ...finding.toJSON(), location: { ...finding.location, file } });
    });
    return { ...scan, target: projectDir, findings };
  }

  /** Correlates the findings of the given scans; reads route handlers only when they can matter. */
  private async correlateScans(scans: readonly StoredScanResult[], root?: string): Promise<CorrelatedFinding[]> {
    const findings = scans.flatMap((scan) => scan.findings);
    const sast = scans.find((scan) => scan.engine === "SAST");
    const needsRoutes = findings.some((finding) => finding.location.url && finding.location.param);
    const files = sast ? filesOf(sast) : [];
    const routes =
      sast && needsRoutes && files.length > 0 ? await RouteIndex.build(root ?? sast.target, files) : RouteIndex.empty;
    return this.correlation.correlate(findings, routes);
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

function filesOf(scan: StoredScanResult): string[] {
  return scan.findings.flatMap((finding) => (finding.location.file ? [finding.location.file] : []));
}
