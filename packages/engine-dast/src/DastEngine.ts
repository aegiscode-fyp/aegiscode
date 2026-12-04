import {
  type EngineScanResult,
  type EngineType,
  ScanEngine,
  type ScanOptions,
  TargetUnreachableError,
} from "@aegiscode/core";
import { DockerZapRunner } from "./DockerZapRunner.js";
import { ZapReportParser } from "./ZapReportParser.js";

export interface DastEngineOptions {
  runner?: DockerZapRunner;
  parser?: ZapReportParser;
  /** How long the reachability check waits for the target to answer. */
  reachabilityTimeoutMs?: number;
}

interface RawZapOutput {
  report: string;
  scannedOrigin: string;
  targetOrigin: string;
}

/**
 * SRS class DastEngine (sequence diagram 14): checkDockerStatus -> checkTargetReachability
 * -> runTargetedScan (OWASP ZAP in Docker) -> parseAndNormalizeReport.
 */
export class DastEngine extends ScanEngine {
  readonly engineType: EngineType = "DAST";
  private readonly runner: DockerZapRunner;
  private readonly parser: ZapReportParser;
  private readonly reachabilityTimeoutMs: number;

  constructor(options: DastEngineOptions = {}) {
    super();
    this.runner = options.runner ?? new DockerZapRunner();
    this.parser = options.parser ?? new ZapReportParser();
    this.reachabilityTimeoutMs = options.reachabilityTimeoutMs ?? 5_000;
  }

  /** SRS checkDockerStatus(). */
  async checkPrerequisites(): Promise<void> {
    await this.runner.checkDockerStatus();
  }

  async scan(targetUrl: string, options: ScanOptions = {}): Promise<EngineScanResult> {
    await this.checkTargetReachability(targetUrl);
    const { report, scannedOrigin, warnings } = await this.runner.run(targetUrl, options.seedUrls ?? []);
    const result = this.normalize({ report, scannedOrigin, targetOrigin: new URL(targetUrl).origin } satisfies RawZapOutput);
    return { findings: result.findings, warnings: [...warnings, ...result.warnings] };
  }

  /** SRS checkTargetReachability(url): any HTTP answer counts, even an error page. */
  async checkTargetReachability(targetUrl: string): Promise<void> {
    try {
      await fetch(targetUrl, { redirect: "manual", signal: AbortSignal.timeout(this.reachabilityTimeoutMs) });
    } catch (error) {
      throw new TargetUnreachableError(
        `${targetUrl} did not answer within ${this.reachabilityTimeoutMs / 1000}s. Start the app, check the ` +
          "URL and port, then scan again.",
        { cause: error },
      );
    }
  }

  protected normalize(raw: unknown): EngineScanResult {
    const { report, scannedOrigin, targetOrigin } = raw as RawZapOutput;
    return this.parser.parse(report, { scannedOrigin, targetOrigin });
  }
}
