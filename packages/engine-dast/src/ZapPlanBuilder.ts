/**
 * ZAP scan rules AegisCode runs in the active scan (FR-04), and what they find.
 * Every other active rule is switched off, which keeps the scan targeted and short (NFR-12).
 */
export const TARGETED_RULES = [
  { id: 40018, vulnerabilityType: "sql-injection" },
  { id: 40012, vulnerabilityType: "xss" }, // reflected
  { id: 40014, vulnerabilityType: "xss" }, // persistent
  { id: 40026, vulnerabilityType: "xss" }, // DOM-based, run in the headless Firefox of the ZAP image
  { id: 6, vulnerabilityType: "path-traversal" },
  { id: 90020, vulnerabilityType: "command-injection" }, // OS command injection
  { id: 90019, vulnerabilityType: "code-injection" }, // server-side JavaScript code injection
  { id: 90035, vulnerabilityType: "code-injection" }, // server-side template injection
  { id: 20019, vulnerabilityType: "open-redirect" }, // external redirect
] as const;

export interface ZapPlanOptions {
  /** Target URL as ZAP (inside the container) sees it. */
  targetUrl: string;
  /** Extra URLs on the target to request before crawling. */
  seedUrls: readonly string[];
  /** Folder inside the container where the plan lives and the report is written. */
  workDir: string;
  spiderMinutes: number;
  passiveScanMinutes: number;
  activeScanMinutes: number;
}

export const REPORT_FILE = "zap-report";

/** Characters RFC 3986 allows in a path, query or fragment, plus "%" for existing escapes. */
const NOT_URI_CHAR = /[^A-Za-z0-9\-._~!$&'()*+,;=:@/?%]/gu;

/**
 * Rewrites a URL so ZAP's strict (RFC 3986) parser accepts it. WHATWG URLs, which Node uses,
 * keep characters such as { } | ^ [ ] unencoded in the query, and ZAP stops the whole plan when
 * a requestor URL contains one. This percent-encodes them, and any "%" that does not start an
 * escape. Throws when the text is not a URL at all.
 */
export function toZapUri(url: string): string {
  const parsed = new URL(url);
  const { pathname, search, hash } = parsed;
  const prefix = parsed.href.slice(0, parsed.href.length - pathname.length - search.length - hash.length);
  const encode = (part: string) =>
    part.replace(/%(?![0-9A-Fa-f]{2})/g, "%25").replace(NOT_URI_CHAR, (char) => encodeURIComponent(char));
  return prefix + encode(pathname) + encode(search) + (hash ? `#${encode(hash.slice(1))}` : "");
}

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * SRS ZapPlanBuilder: writes the ZAP Automation Framework plan for one targeted scan:
 * request the seed URLs, crawl the target, wait for passive checks, attack with the targeted
 * targeted rules only, then write a traditional-json report.
 *
 * The plan is written as JSON, which is valid YAML, so no value (URL, path) can break the
 * file's structure.
 */
export class ZapPlanBuilder {
  build(options: ZapPlanOptions): string {
    const origin = new URL(options.targetUrl).origin;
    const context = "aegiscode-target";
    const jobs: unknown[] = [];
    if (options.seedUrls.length > 0) {
      jobs.push({ type: "requestor", requests: options.seedUrls.map((url) => ({ url, method: "GET" })) });
    }
    jobs.push(
      { type: "spider", parameters: { context, maxDuration: options.spiderMinutes } },
      { type: "passiveScan-wait", parameters: { maxDuration: options.passiveScanMinutes } },
      // Besides query strings and bodies, attack the URL path segments too, so route parameters
      // such as /invoices/:name are tested. (Input vectors are set by this job, not by activeScan.)
      {
        type: "activeScan-config",
        inputVectors: {
          urlQueryStringAndDataDrivenNodes: { enabled: true, addParam: false, odata: false },
          postData: { enabled: true, multiPartFormData: true, xml: true, json: { enabled: true, scanNullValues: false } },
          urlPath: true,
        },
      },
      {
        type: "activeScan",
        // Two scan threads: the DOM XSS rule starts one headless Firefox per thread, and more
        // browsers than that can run a developer laptop out of memory.
        parameters: { context, maxScanDurationInMins: options.activeScanMinutes, threadPerHost: 2 },
        policyDefinition: {
          defaultStrength: "medium",
          defaultThreshold: "off",
          rules: TARGETED_RULES.map((rule) => ({ id: rule.id, strength: "medium", threshold: "medium" })),
        },
      },
      {
        type: "report",
        parameters: { template: "traditional-json", reportDir: options.workDir, reportFile: REPORT_FILE },
      },
    );
    const plan = {
      env: {
        contexts: [{ name: context, urls: [options.targetUrl], includePaths: [`${escapeRegex(origin)}.*`] }],
        parameters: { failOnError: true, failOnWarning: false, progressToStdout: true },
      },
      jobs,
    };
    return `${JSON.stringify(plan, null, 2)}\n`;
  }
}
