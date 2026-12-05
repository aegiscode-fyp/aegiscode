import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { EngineType } from "../domain/EngineType.js";
import { Finding, type FindingProps } from "../domain/Finding.js";
import { severityRank, type Severity } from "../domain/Severity.js";
import type { ScanResult } from "../pipeline/ScanPipeline.js";

interface StoredScan {
  target: string;
  startedAt: string;
  durationMs: number;
  findings: FindingProps[];
  /** Missing in files written before warnings were stored. */
  warnings?: string[];
}

interface StoreFile {
  version: 1;
  scans: Partial<Record<EngineType, StoredScan>>;
}

/** The stored result of the latest scan of one engine. */
export interface StoredScanResult {
  engine: EngineType;
  /** Absolute path or URL that was scanned; SAST file paths are relative to it. */
  target: string;
  startedAt: string;
  durationMs: number;
  findings: Finding[];
  /** The scan's warnings; undefined when unknown (older results file). */
  warnings?: string[];
}

export interface FindingsFilter {
  engine?: EngineType;
  minSeverity?: Severity;
  limit?: number;
}

/**
 * Keeps the latest results of each engine in <project>/.aegiscode/findings.json,
 * so get_findings can answer without scanning again. Local only, never uploaded.
 */
export class FindingsStore {
  readonly filePath: string;

  constructor(projectDir: string) {
    this.filePath = join(projectDir, ".aegiscode", "findings.json");
  }

  /** Replace the stored results of this engine with the new scan. */
  async save(result: ScanResult): Promise<void> {
    const data = await this.read();
    data.scans[result.engine] = {
      target: result.target,
      startedAt: result.startedAt,
      durationMs: result.durationMs,
      findings: result.findings.map((finding) => finding.toJSON()),
      warnings: result.warnings,
    };
    await mkdir(dirname(this.filePath), { recursive: true });
    await writeFile(this.filePath, `${JSON.stringify(data, null, 2)}\n`, "utf8");
  }

  /** The latest stored scan of each engine. */
  async getScans(): Promise<StoredScanResult[]> {
    const data = await this.read();
    return Object.entries(data.scans).flatMap(([engine, scan]) =>
      scan
        ? [
            {
              engine: engine as EngineType,
              target: scan.target,
              startedAt: scan.startedAt,
              durationMs: scan.durationMs,
              findings: scan.findings.map((props) => new Finding(props)),
              warnings: scan.warnings,
            },
          ]
        : [],
    );
  }

  /** Stored engine findings (not correlated), most severe first, optionally filtered. */
  async getFindings(filter: FindingsFilter = {}): Promise<Finding[]> {
    let findings = (await this.getScans()).flatMap((scan) => scan.findings);
    if (filter.engine) {
      findings = findings.filter((finding) => finding.engine === filter.engine);
    }
    if (filter.minSeverity) {
      const min = severityRank(filter.minSeverity);
      findings = findings.filter((finding) => severityRank(finding.severity) >= min);
    }
    findings.sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
    return filter.limit === undefined ? findings : findings.slice(0, filter.limit);
  }

  private async read(): Promise<StoreFile> {
    try {
      return JSON.parse(await readFile(this.filePath, "utf8")) as StoreFile;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return { version: 1, scans: {} };
      }
      throw error;
    }
  }
}
