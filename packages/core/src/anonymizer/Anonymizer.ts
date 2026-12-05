import { createHash, createHmac } from "node:crypto";
import type { CorrelatedFinding } from "../correlation/CorrelatedFinding.js";
import { RouteIndex } from "../correlation/RouteIndex.js";
import type { EngineType } from "../domain/EngineType.js";
import type { Severity } from "../domain/Severity.js";
import { SourceLines } from "./SourceLines.js";

/**
 * Where the finding is (FR-10): a project-relative file and line, and for dynamic findings
 * the attacked URL path and parameter name, by default only as keyed hashes.
 */
export interface AnonymizedLocation {
  /** "src/routes/users.js", or "sha256:<64 hex>" (an HMAC) in strict mode. */
  file?: string;
  line?: number;
  /** "sha256:<64 hex>" (HMAC of the URL path), or the path itself ("/products") in plain mode. */
  endpoint?: string;
  /** "sha256:<64 hex>" (HMAC of the parameter name), or the name itself in plain mode. Never a value. */
  param?: string;
}

/**
 * How the URL path and parameter of a dynamic finding are sent:
 * - "hashed": HMAC-SHA256 with the project key. The dashboard can tell different pages apart,
 *   but nobody can read which page it is (SRS FR-10: identifiers are not sent in clear text).
 * - "plain": the path and name in clear text. Only if FR-10 is changed to allow it.
 * - "none": not sent.
 */
export type EndpointMode = "hashed" | "plain" | "none";

/**
 * SRS class AnonymizedFinding: the only form of a finding that may leave the machine
 * (FR-10, FR-12). No message, code, string literal, secret, query string, parameter value or
 * absolute path.
 */
export interface AnonymizedFinding {
  /** SHA-256 (64 hex) identity that stays the same across scans of the same issue. */
  fingerprint: string;
  vulnerabilityType: string;
  severity: Severity;
  reportingEngines: EngineType[];
  confidenceScore: number;
  cwe?: string;
  /** e.g. ["A03:2021", "A05:2025"]. */
  owasp?: string[];
  /** AegisCode and ZAP rule ids, e.g. "aegiscode.javascript.xss.tainted-response", "zap-40012"; at most 10. */
  ruleIds: string[];
  location?: AnonymizedLocation;
}

export interface AnonymizeOptions {
  /**
   * The project's secret for HMAC-SHA256 hashes (see loadPathKey). A plain hash of a common
   * value such as "/login" or "src/app.js" could be guessed, a keyed one cannot.
   */
  hashKey?: string;
  /** Strict mode (--redact-paths): send the HMAC of each file path instead of the path. */
  redactPaths?: boolean;
  /** Default "none". "hashed" needs hashKey. */
  endpoints?: EndpointMode;
  /** Source of the files with findings, for line-independent fingerprints. */
  source?: SourceLines;
  /**
   * The project's routes (RouteIndex.buildForProject), so a bug inside a route handler has the
   * same fingerprint whether SAST, DAST or both reported it.
   */
  routes?: RouteIndex;
}

const TYPE = /^[a-z0-9][a-z0-9-]{0,127}$/;
const CWE = /^CWE-[1-9][0-9]{0,4}$/;
const RULE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const OWASP = /^A(?:0[1-9]|10):20(?:21|25)$/;
const PARAM = /^[A-Za-z0-9_.\-[\]:@]{1,128}$/;
const ENDPOINT = /^\/[A-Za-z0-9\-._~%!$&'()*+,;=:@/{}]{0,511}$/;
const MAX_PATH = 512;
const MAX_RULE_IDS = 10;

/**
 * SRS class Anonymizer. Builds an AnonymizedFinding by ALLOW-LISTING fields: each field is
 * copied only if it has the shape the platform's ingest contract allows, everything else is
 * dropped. Nothing free-form (messages, code, warnings) is ever copied.
 */
export class Anonymizer {
  /** SRS redactionRules: what is removed, for the preview and the documentation. */
  readonly redactionRules: readonly string[] = [
    "messages, fix text and warnings are not sent",
    "source code, string literals and secrets are not sent",
    "query strings, parameter values and attack strings are not sent",
    "absolute paths are not sent; file paths are project-relative (an HMAC in strict mode)",
    "URL paths and parameter names are sent only as keyed hashes (unless plain endpoints are enabled)",
    "values that do not match the expected format are dropped",
  ];

  /** SRS anonymize(f). */
  anonymize(finding: CorrelatedFinding, options: AnonymizeOptions = {}): AnonymizedFinding {
    const key = options.hashKey;
    if ((options.redactPaths || options.endpoints === "hashed") && !key) {
      throw new Error("Hashing paths or endpoints needs the project's hash key.");
    }
    const json = finding.toJSON();
    const code = json.locations.find((at) => at.file !== undefined);
    const web = json.locations.find((at) => at.url !== undefined);
    const file = code ? projectPath(code.file!) : undefined;
    const line = file !== undefined && isLine(code?.line) ? code!.line : undefined;
    const vulnerabilityType = slug(json.vulnerabilityType);

    const anonymized: AnonymizedFinding = {
      fingerprint: fingerprint(
        vulnerabilityType,
        finding,
        file,
        line,
        options.source ?? SourceLines.none,
        options.routes ?? RouteIndex.empty,
      ),
      vulnerabilityType,
      severity: json.severity,
      reportingEngines: json.reportingEngines,
      confidenceScore: json.confidenceScore,
      ruleIds: json.ruleIds.filter((id) => RULE_ID.test(id)).slice(0, MAX_RULE_IDS),
    };
    if (json.cwe && CWE.test(json.cwe)) anonymized.cwe = json.cwe;
    const owasp = (json.owasp ?? []).filter((item) => OWASP.test(item));
    if (owasp.length > 0) anonymized.owasp = owasp;

    const location: AnonymizedLocation = {};
    if (file !== undefined) {
      location.file = options.redactPaths ? hmac(key!, `file\0${file}`) : file;
      if (line !== undefined) location.line = line;
    }
    const mode = options.endpoints ?? "none";
    const endpoint = mode !== "none" && web ? endpointOf(web.url!) : undefined;
    if (endpoint !== undefined) {
      const param = web!.param !== undefined && PARAM.test(web!.param) ? web!.param : undefined;
      if (mode === "plain") {
        location.endpoint = endpoint;
        if (param !== undefined) location.param = param;
      } else {
        location.endpoint = hmac(key!, `endpoint\0${endpoint}`);
        if (param !== undefined) location.param = hmac(key!, `param\0${endpoint}\0${param}`);
      }
    }
    if (location.file !== undefined || location.endpoint !== undefined) anonymized.location = location;
    return anonymized;
  }
}

/**
 * Identity of the issue: the same in every scan, and the same whichever engines found it.
 * - Inside a route handler: type + the handler's file and route path. SAST knows the file and
 *   line, DAST knows the URL and parameter; both lead to the same handler, so a bug keeps its
 *   identity when the second engine confirms it later. One finding per type per handler.
 * - Other code: type + file + a hash of the code on the line (not the line number, so adding
 *   lines above it does not make it a new finding).
 * - A URL no handler could be found for: type + URL path + parameter, without host and port.
 * The inputs are hashed here and never sent.
 */
function fingerprint(
  type: string,
  finding: CorrelatedFinding,
  file: string | undefined,
  line: number | undefined,
  source: SourceLines,
  routes: RouteIndex,
): string {
  if (file !== undefined && line !== undefined) {
    const handler = routes.handlerAt(file, line);
    if (handler) return sha256(`route\0${type}\0${handler.file}\0${handler.path}`);
    const code = source.codeAt(file, line);
    return sha256(code ? `code\0${type}\0${file}\0${sha256(code.code)}\0${code.occurrence}` : `line\0${type}\0${file}\0${line}`);
  }
  const web = finding.locations.find((at) => at.url !== undefined);
  if (!web) return sha256(`other\0${type}\0${file ?? ""}\0${finding.correlationId}`);
  const path = endpointOf(web.url!) ?? "";
  const route = web.param !== undefined ? routes.routeOf(path, web.param) : undefined;
  if (route) return sha256(`route\0${type}\0${route.file}\0${route.path}`);
  return sha256(`web\0${type}\0${path}\0${web.param ?? ""}`);
}

/** A project-relative path the platform accepts, or undefined. */
function projectPath(file: string): string | undefined {
  const path = file.replaceAll("\\", "/").replace(/^\.\//, "");
  if (!path || path.length > MAX_PATH || path.startsWith("/") || path.startsWith("~")) return undefined;
  if (/^[A-Za-z]:/.test(path) || /\p{C}/u.test(path)) return undefined;
  if (path.split("/").some((part) => part === "" || part === "." || part === "..")) return undefined;
  return path;
}

/** The URL's path only: no scheme, host, query string or fragment. */
function endpointOf(url: string): string | undefined {
  try {
    const path = new URL(url).pathname;
    return ENDPOINT.test(path) && !path.startsWith("//") ? path : undefined;
  } catch {
    return undefined;
  }
}

function isLine(line: number | undefined): line is number {
  return line !== undefined && Number.isInteger(line) && line >= 1;
}

/** e.g. "Content Security Policy (CSP) Header Not Set" -> "content-security-policy-csp-header-not-set". */
function slug(type: string): string {
  if (TYPE.test(type)) return type;
  const value = type.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+/, "").slice(0, 128).replace(/-+$/, "");
  return TYPE.test(value) ? value : "unknown";
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function hmac(key: string, value: string): string {
  return `sha256:${createHmac("sha256", key).update(value).digest("hex")}`;
}
