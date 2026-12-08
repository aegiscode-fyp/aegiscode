import { createHash } from "node:crypto";
import { type Confidence, type EngineScanResult, Finding, ScanFailedError, type Severity } from "@aegiscode/core";
import { TARGETED_RULES } from "./ZapPlanBuilder.js";

interface ZapInstance {
  uri?: string;
  method?: string;
  param?: string;
  attack?: string;
}

interface ZapAlert {
  pluginid?: string;
  alert?: string;
  name?: string;
  riskcode?: string;
  confidence?: string;
  cweid?: string;
  solution?: string;
  instances?: ZapInstance[];
}

interface ZapReport {
  site?: { "@name"?: string; alerts?: ZapAlert[] }[];
}

export interface ZapParseOptions {
  /** Origin ZAP used (e.g. http://host.docker.internal:3000) ... */
  scannedOrigin: string;
  /** ... and the origin the user gave (e.g. http://localhost:3000), so reported URLs are the user's. */
  targetOrigin: string;
}

const RISK_SEVERITY: Record<string, Severity> = { "3": "high", "2": "medium", "1": "low" };

/** ZAP confidence: 1 low, 2 medium, 3 high, 4 confirmed by a user. */
const ZAP_CONFIDENCE: Record<string, Confidence> = { "1": "low", "2": "medium", "3": "high", "4": "high" };

/** Severity and fix of a confirmed attack; the severity is the one the SAST rules use for the same class. */
const FIXES: Record<string, { severity: Severity; fix: string }> = {
  "sql-injection": {
    severity: "critical",
    fix: "Use parameterized queries (placeholders) instead of building SQL from request input.",
  },
  xss: {
    severity: "high",
    fix: "HTML-escape request input before writing it into a page, or use a template engine that escapes by default.",
  },
  "command-injection": {
    severity: "critical",
    fix: "Do not build shell commands from request input; run the program with execFile() and an argument array, and validate each argument.",
  },
  "code-injection": {
    severity: "critical",
    fix: "Never evaluate request input as code or as a template; keep templates fixed and pass user data only as template variables.",
  },
  "open-redirect": {
    severity: "medium",
    fix: "Redirect only to relative paths you check (a single leading \"/\") or to entries of an allow-list.",
  },
  "path-traversal": {
    severity: "high",
    fix: "Do not build file paths from request input; map the input to an allowlist of files, or check that the resolved path stays inside the intended folder.",
  },
};
const TARGETED: Record<string, { vulnerabilityType: string; severity: Severity; fix: string }> = {};
for (const rule of TARGETED_RULES) {
  TARGETED[String(rule.id)] = { vulnerabilityType: rule.vulnerabilityType, ...FIXES[rule.vulnerabilityType]! };
}

/** ZAP confidence "0" means a user marked the alert as a false positive. */
const FALSE_POSITIVE = "0";

/**
 * SRS parseAndNormalizeReport(): ZAP traditional-json report -> findings.
 * - The targeted attack rules give one finding per URL path + parameter. The URL keeps no
 *   query string, because ZAP's attack values are in it.
 * - Other alerts (passive checks such as missing security headers) give one finding per rule,
 *   so a header missing on 20 pages is one finding, not 20. Informational alerts are skipped.
 * - Response evidence is never read, because it can contain the app's data.
 */
export class ZapReportParser {
  parse(json: string, options: ZapParseOptions): EngineScanResult {
    let report: ZapReport;
    try {
      report = JSON.parse(json) as ZapReport;
    } catch {
      throw new ScanFailedError("ZAP wrote a report that is not valid JSON.");
    }
    if (!Array.isArray(report.site)) {
      throw new ScanFailedError("The ZAP report has no site list.");
    }

    const findings = new Map<string, Finding>();
    const sites = report.site.filter((site) => this.sameOrigin(site["@name"], options.scannedOrigin));
    for (const alert of sites.flatMap((site) => site.alerts ?? [])) {
      if (alert.confidence === FALSE_POSITIVE) continue;
      const pluginId = alert.pluginid ?? "unknown";
      const targeted = TARGETED[pluginId];
      if (targeted) {
        for (const instance of alert.instances ?? []) {
          const finding = this.targetedFinding(alert, pluginId, targeted, instance, options);
          findings.set(finding.findingId, finding);
        }
      } else if (RISK_SEVERITY[alert.riskcode ?? "0"]) {
        const finding = this.groupedFinding(alert, pluginId, options);
        findings.set(finding.findingId, finding);
      }
    }

    const warnings: string[] = [];
    if (sites.length === 0) {
      warnings.push(
        `ZAP could not load any page of ${options.targetOrigin}. Check that the app answers there, and pass the ` +
          "paths of its routes so ZAP can attack them.",
      );
    }
    return { findings: [...findings.values()], warnings };
  }

  private targetedFinding(
    alert: ZapAlert,
    pluginId: string,
    targeted: { vulnerabilityType: string; severity: Severity; fix: string },
    instance: ZapInstance,
    options: ZapParseOptions,
  ): Finding {
    const url = this.userUrl(instance.uri, options);
    const method = instance.method ?? "GET";
    const param = instance.param || undefined;
    const where = param ? `Parameter "${param}" of ${method} ${url}` : `${method} ${url}`;
    const attack = instance.attack ? ` ZAP's attack: ${instance.attack}` : "";
    return new Finding({
      findingId: this.id(pluginId, method, url, param ?? ""),
      engine: "DAST",
      vulnerabilityType: targeted.vulnerabilityType,
      severity: targeted.severity,
      message: `${where} is vulnerable (${alert.alert ?? alert.name ?? "ZAP alert"}). ${targeted.fix}${attack}`,
      location: { url, param },
      ruleId: `zap-${pluginId}`,
      cwe: this.cwe(alert.cweid),
      confidence: ZAP_CONFIDENCE[alert.confidence ?? ""],
    });
  }

  private groupedFinding(alert: ZapAlert, pluginId: string, options: ZapParseOptions): Finding {
    const instances = alert.instances ?? [];
    const url = this.userUrl(instances[0]?.uri, options);
    const others = instances.length > 1 ? ` (and ${instances.length - 1} more URL(s))` : "";
    const name = alert.alert ?? alert.name ?? "ZAP alert";
    const fix = this.firstSentence(alert.solution);
    return new Finding({
      findingId: this.id(pluginId, "", options.targetOrigin, ""),
      engine: "DAST",
      vulnerabilityType: this.slug(name),
      severity: RISK_SEVERITY[alert.riskcode ?? "1"] ?? "low",
      message: `${name} at ${url}${others}.${fix ? ` ${fix}` : ""}`,
      location: { url },
      ruleId: `zap-${pluginId}`,
      cwe: this.cwe(alert.cweid),
      confidence: ZAP_CONFIDENCE[alert.confidence ?? ""],
    });
  }

  /** The instance URL without query or fragment, on the origin the user gave. */
  private userUrl(uri: string | undefined, options: ZapParseOptions): string {
    try {
      const url = new URL(uri ?? options.scannedOrigin);
      return `${options.targetOrigin}${url.pathname}`;
    } catch {
      return options.targetOrigin;
    }
  }

  private sameOrigin(name: string | undefined, origin: string): boolean {
    try {
      return new URL(name ?? "").origin === origin;
    } catch {
      return false;
    }
  }

  private id(...parts: string[]): string {
    return createHash("sha256").update(parts.join("\0")).digest("hex").slice(0, 16);
  }

  private cwe(cweid: string | undefined): string | undefined {
    return cweid && /^\d+$/.test(cweid) && cweid !== "0" ? `CWE-${cweid}` : undefined;
  }

  private slug(name: string): string {
    return name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "zap-alert";
  }

  /** ZAP's solution text is HTML; keep its first sentence as plain text. */
  private firstSentence(html: string | undefined): string {
    const text = (html ?? "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
    return text.split(/(?<=\.)\s/)[0] ?? "";
  }
}
