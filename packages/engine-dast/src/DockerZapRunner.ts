import { randomBytes } from "node:crypto";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DependencyError, ProcessRunner, ScanFailedError } from "@aegiscode/core";
import { REPORT_FILE, toZapUri, ZapPlanBuilder } from "./ZapPlanBuilder.js";

/** Pinned ZAP image, so every scan uses the same scan rules. */
export const ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.1";

/** Time caps of the scan steps (NFR-12: the attack phase is capped at about 5 minutes). */
export const ZAP_LIMITS = { spiderMinutes: 1, passiveScanMinutes: 1, activeScanMinutes: 5 } as const;

/** Hard stop for the whole container: the caps above plus ZAP start-up and reporting. */
export const ZAP_TIMEOUT_MS = 15 * 60_000;

const CONTAINER_WORK_DIR = "/zap/wrk";

/**
 * Hosts the headless Firefox of ZAP's DOM XSS rule contacts on its own (remote settings,
 * telemetry, safe browsing, updates, captive-portal checks). They are pointed at 127.0.0.1 inside
 * the container, so a scan never reaches the internet; the zero-upload proof
 * (aegiscode-demo-apps/evaluation/zero-upload) captured the first three of them before this list.
 */
export const BROWSER_BLOCKED_HOSTS = [
  "firefox.settings.services.mozilla.com",
  "firefox-settings-attachments.cdn.mozilla.net",
  "content-signature-2.cdn.mozilla.net",
  "incoming.telemetry.mozilla.org",
  "push.services.mozilla.com",
  "detectportal.firefox.com",
  "location.services.mozilla.com",
  "shavar.services.mozilla.com",
  "safebrowsing.googleapis.com",
  "aus5.mozilla.org",
  "normandy.cdn.mozilla.net",
  "classify-client.services.mozilla.com",
  "tracking-protection.cdn.mozilla.net",
  "versioncheck-bg.addons.mozilla.org",
  "services.addons.mozilla.org",
  "contile.services.mozilla.com",
  "getpocket.cdn.mozilla.net",
  "spocs.getpocket.com",
  "ciscobinary.openh264.org",
  "redirector.gvt1.com",
] as const;
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export interface ZapRunResult {
  /** The traditional-json report, as text. */
  report: string;
  /** Origin ZAP used for the target, e.g. http://host.docker.internal:3000. */
  scannedOrigin: string;
  /** ZAP's "Automation plan warnings", e.g. a page that answered 404. ZAP then exits with code 2. */
  warnings: string[];
}

/**
 * SRS runTargetedScan(url): runs one ZAP Automation Framework plan in Docker.
 * - Linux: the container shares the host network, so localhost means the user's computer.
 * - Windows/macOS (Docker Desktop): localhost is rewritten to host.docker.internal.
 * ZAP is started with -silent, so it makes no requests of its own (update checks, news), and the
 * browser's own service hosts are blocked (BROWSER_BLOCKED_HOSTS).
 */
export class DockerZapRunner {
  constructor(
    private readonly processes = new ProcessRunner(),
    private readonly planBuilder = new ZapPlanBuilder(),
    private readonly platform: NodeJS.Platform = process.platform,
  ) {}

  /** SRS checkDockerStatus(): Docker runs and the ZAP image is present (pulled once if not). */
  async checkDockerStatus(): Promise<void> {
    if (!(await this.processes.isAvailable("docker", ["info"]))) {
      throw new DependencyError("Docker is not installed or not running. Install and start Docker, then try again.");
    }
    if (await this.processes.isAvailable("docker", ["image", "inspect", ZAP_IMAGE])) return;
    const pull = await this.processes.run("docker", ["pull", ZAP_IMAGE], { timeoutMs: 30 * 60_000 });
    if (pull.exitCode !== 0) {
      throw new DependencyError(
        `The OWASP ZAP image is not installed and could not be downloaded. While online, run: docker pull ${ZAP_IMAGE}`,
      );
    }
  }

  async run(targetUrl: string, seedUrls: readonly string[]): Promise<ZapRunResult> {
    const hostNetwork = this.platform === "linux";
    const toContainer = (url: string) => toZapUri(hostNetwork ? url : this.viaDockerHost(url));
    const containerTarget = toContainer(targetUrl);
    // One unusable seed must not stop the scan: ZAP fails the whole plan on an invalid
    // requestor URL, so such a seed is skipped with a warning instead.
    const seeds: string[] = [];
    const skipped: string[] = [];
    for (const url of seedUrls) {
      try {
        seeds.push(toContainer(url));
      } catch {
        skipped.push(`Skipped seed URL ${JSON.stringify(url)}: it is not a valid URL.`);
      }
    }

    const workDir = await mkdtemp(join(tmpdir(), "aegiscode-zap-"));
    try {
      // ZAP runs as user "zap" (uid 1000) in the container and must write its report here.
      await chmod(workDir, 0o777);
      const plan = this.planBuilder.build({
        targetUrl: containerTarget,
        seedUrls: seeds,
        workDir: CONTAINER_WORK_DIR,
        ...ZAP_LIMITS,
      });
      await writeFile(join(workDir, "plan.yaml"), plan, { mode: 0o644 });

      const container = `aegiscode-zap-${randomBytes(4).toString("hex")}`;
      const args = [
        "run",
        "--rm",
        "--name",
        container,
        ...(hostNetwork ? ["--network", "host"] : ["--add-host", "host.docker.internal:host-gateway"]),
        ...BROWSER_BLOCKED_HOSTS.flatMap((host) => ["--add-host", `${host}:127.0.0.1`]),
        // ZAP looks up its own name "zap"; answer it inside the container instead of the LAN's DNS.
        "--add-host",
        "zap:127.0.0.1",
        "-v",
        `${workDir}:${CONTAINER_WORK_DIR}:rw`,
        ZAP_IMAGE,
        "zap.sh",
        "-cmd",
        "-silent",
        "-autorun",
        `${CONTAINER_WORK_DIR}/plan.yaml`,
      ];
      const result = await this.processes.run("docker", args, { timeoutMs: ZAP_TIMEOUT_MS });
      if (result.timedOut) {
        await this.processes.run("docker", ["rm", "-f", container], { timeoutMs: 30_000 }).catch(() => undefined);
        throw new ScanFailedError(`ZAP did not finish within ${ZAP_TIMEOUT_MS / 60_000} minutes and was stopped.`);
      }
      let report: string;
      try {
        report = await readFile(join(workDir, `${REPORT_FILE}.json`), "utf8");
      } catch {
        const tail = `${result.stdout}\n${result.stderr}`.trim().split("\n").slice(-5).join(" | ");
        throw new ScanFailedError(`ZAP exited with code ${result.exitCode} without writing a report: ${tail}`);
      }
      return {
        report,
        scannedOrigin: new URL(containerTarget).origin,
        warnings: [...skipped, ...this.planWarnings(result.stdout)],
      };
    } finally {
      await rm(workDir, { recursive: true, force: true });
    }
  }

  /** The tab-indented lines after "Automation plan warnings:" in ZAP's output. */
  private planWarnings(stdout: string): string[] {
    const lines = stdout.split(/\r?\n/);
    const start = lines.findIndex((line) => line.trim() === "Automation plan warnings:");
    if (start === -1) return [];
    const warnings: string[] = [];
    for (const line of lines.slice(start + 1)) {
      if (!line.startsWith("\t")) break;
      warnings.push(`ZAP: ${line.trim()}`);
    }
    return warnings;
  }

  private viaDockerHost(url: string): string {
    const parsed = new URL(url);
    if (LOOPBACK.has(parsed.hostname)) parsed.hostname = "host.docker.internal";
    return parsed.toString();
  }
}
