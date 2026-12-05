import { describe, expect, it } from "vitest";
import { CorrelatedFinding } from "../correlation/CorrelatedFinding.js";
import { RouteIndex } from "../correlation/RouteIndex.js";
import { Finding, type FindingProps } from "../domain/Finding.js";
import { Anonymizer } from "./Anonymizer.js";
import { SourceLines } from "./SourceLines.js";

const SECRET = "sk_live_51HxQ2v9Z";
const sastProps: FindingProps = {
  findingId: "s1",
  engine: "SAST",
  vulnerabilityType: "hardcoded-secret",
  severity: "high",
  confidence: "high",
  message: `Hard-coded secret "${SECRET}" in const stripeKey.`,
  location: { file: "src/pay.js", line: 2, column: 7 },
  ruleId: "aegiscode.javascript.hardcoded-secret.api-key",
  cwe: "CWE-798",
};
const source = SourceLines.fromText({ "src/pay.js": `import x from "y";\nconst stripeKey = "${SECRET}";\n` });

function one(props: FindingProps): CorrelatedFinding {
  return new CorrelatedFinding(new Finding(props));
}

describe("Anonymizer", () => {
  const anonymizer = new Anonymizer();

  it("keeps only allow-listed fields (FR-10)", () => {
    const result = anonymizer.anonymize(one(sastProps), { source });

    expect(result).toEqual({
      fingerprint: expect.stringMatching(/^[0-9a-f]{64}$/),
      vulnerabilityType: "hardcoded-secret",
      severity: "high",
      reportingEngines: ["SAST"],
      confidenceScore: 0.8,
      cwe: "CWE-798",
      ruleIds: ["aegiscode.javascript.hardcoded-secret.api-key"],
      location: { file: "src/pay.js", line: 2 },
    });
    expect(JSON.stringify(result)).not.toContain(SECRET);
    expect(JSON.stringify(result)).not.toContain("stripeKey");
  });

  it("sends an HMAC of the path in strict mode, which depends on the project's key", () => {
    const a = anonymizer.anonymize(one(sastProps), { source, redactPaths: true, hashKey: "project-a-secret-key" });
    const b = anonymizer.anonymize(one(sastProps), { source, redactPaths: true, hashKey: "project-b-secret-key" });
    expect(a.location).toEqual({ file: expect.stringMatching(/^sha256:[0-9a-f]{64}$/), line: 2 });
    expect(a.location!.file).not.toBe(b.location!.file);
    expect(JSON.stringify(a)).not.toContain("pay.js");
    // The identity does not depend on the key.
    expect(a.fingerprint).toBe(b.fingerprint);
  });

  it("keeps the rule's OWASP codes", () => {
    const result = anonymizer.anonymize(one({ ...sastProps, owasp: ["A07:2021", "A04:2025", "A99:2021"] }), { source });
    expect(result.owasp).toEqual(["A07:2021", "A04:2025"]);
  });

  it("keeps the fingerprint when lines are added above the finding", () => {
    const before = anonymizer.anonymize(one(sastProps), { source });
    const moved = SourceLines.fromText({
      "src/pay.js": `import x from "y";\n// new comment\n\nconst  stripeKey =  "${SECRET}";\n`,
    });
    const after = anonymizer.anonymize(one({ ...sastProps, location: { file: "src/pay.js", line: 4 } }), {
      source: moved,
    });
    expect(after.fingerprint).toBe(before.fingerprint);
    expect(after.location?.line).toBe(4);
  });

  it("gives two identical lines different fingerprints", () => {
    const twice = SourceLines.fromText({ "a.js": "eval(x);\neval(x);\n" });
    const props = { ...sastProps, vulnerabilityType: "code-injection" };
    const first = anonymizer.anonymize(one({ ...props, location: { file: "a.js", line: 1 } }), { source: twice });
    const second = anonymizer.anonymize(one({ ...props, location: { file: "a.js", line: 2 } }), { source: twice });
    expect(first.fingerprint).not.toBe(second.fingerprint);
  });

  it("gives a SAST finding the same fingerprint whether or not DAST confirmed it", () => {
    const dast = new Finding({
      findingId: "d1",
      engine: "DAST",
      vulnerabilityType: "hardcoded-secret",
      severity: "critical",
      message: "x",
      location: { url: "http://localhost:3000/pay", param: "key" },
    });
    const merged = one(sastProps);
    merged.addSource(dast, "route-handler");
    expect(anonymizer.anonymize(merged, { source }).fingerprint).toBe(
      anonymizer.anonymize(one(sastProps), { source }).fingerprint,
    );
  });

  it("sends keyed hashes of the page and parameter, so pages can be told apart but not read (option B)", () => {
    const dast = (findingId: string, url: string, param: string) =>
      one({
        findingId,
        engine: "DAST",
        vulnerabilityType: "sql-injection",
        severity: "critical",
        message: "x",
        location: { url, param },
      });
    const key = "project-secret-key-123";
    const products = anonymizer.anonymize(dast("d1", "http://localhost:3000/products?search=1", "search"), {
      endpoints: "hashed",
      hashKey: key,
    });
    const login = anonymizer.anonymize(dast("d2", "http://localhost:3000/login", "user"), { endpoints: "hashed", hashKey: key });
    const productsAgain = anonymizer.anonymize(dast("d3", "http://127.0.0.1:8080/products", "search"), {
      endpoints: "hashed",
      hashKey: key,
    });

    expect(products.location).toEqual({
      endpoint: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
      param: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
    });
    expect(login.location!.endpoint).not.toBe(products.location!.endpoint);
    expect(productsAgain.location).toEqual(products.location);
    expect(JSON.stringify(products)).not.toMatch(/products|search|localhost/);
    expect(() => anonymizer.anonymize(dast("d4", "http://x/a", "b"), { endpoints: "hashed" })).toThrow(/hash key/);
  });

  it("sends the URL path and parameter name in clear text only in plain mode", () => {
    const dast = new Finding({
      findingId: "d1",
      engine: "DAST",
      vulnerabilityType: "hardcoded-secret",
      severity: "critical",
      message: "x",
      location: { url: "http://localhost:3000/pay?key=s3cr3t#top", param: "key" },
    });
    const merged = one(sastProps);
    merged.addSource(dast, "route-handler");

    expect(anonymizer.anonymize(merged, { source }).location).toEqual({ file: "src/pay.js", line: 2 });
    const withEndpoints = anonymizer.anonymize(merged, { source, endpoints: "plain" });
    expect(withEndpoints.location).toEqual({ file: "src/pay.js", line: 2, endpoint: "/pay", param: "key" });
    expect(JSON.stringify(withEndpoints)).not.toMatch(/s3cr3t|localhost|#top/);
  });

  it("sends no URL or parameter for a DAST-only finding by default, and ignores host and port in its identity", () => {
    const dast = (findingId: string, url: string): FindingProps => ({
      findingId,
      engine: "DAST",
      vulnerabilityType: "sql-injection",
      severity: "critical",
      message: "Parameter \"search\" is vulnerable. ZAP's attack: ' OR 1=1 --",
      location: { url, param: "search" },
      ruleId: "zap-40018",
      cwe: "CWE-89",
    });
    const local = anonymizer.anonymize(one(dast("d1", "http://localhost:3100/products")));
    const ci = anonymizer.anonymize(one(dast("d2", "http://127.0.0.1:8080/products")));

    expect(local.location).toBeUndefined();
    expect(local.fingerprint).toBe(ci.fingerprint);
    const text = JSON.stringify(local);
    for (const leaked of ["localhost", "/products", "search", "OR 1=1"]) expect(text).not.toContain(leaked);
  });

  it("drops values with an unexpected shape", () => {
    const result = anonymizer.anonymize(
      one({
        ...sastProps,
        vulnerabilityType: "Content Security Policy (CSP) Header Not Set",
        cwe: "CWE-79: XSS",
        ruleId: "rule with spaces",
        location: { file: "/home/dev/project/src/pay.js", line: 2 },
      }),
    );
    expect(result.vulnerabilityType).toBe("content-security-policy-csp-header-not-set");
    expect(result.cwe).toBeUndefined();
    expect(result.ruleIds).toEqual([]);
    expect(result.location).toBeUndefined();
  });

  it("uses the line number when the file cannot be read", () => {
    const a = anonymizer.anonymize(one(sastProps));
    const b = anonymizer.anonymize(one({ ...sastProps, location: { file: "src/pay.js", line: 3 } }));
    expect(a.fingerprint).not.toBe(b.fingerprint);
  });
});

describe("Anonymizer fingerprints and route handlers", () => {
  const anonymizer = new Anonymizer();
  const ROUTES = [
    'router.get("/products", (req, res) => {',
    "  const search = req.query.search;",
    '  db.query("SELECT * FROM p WHERE name = \'" + search + "\'");',
    "});",
  ].join("\n");
  const routes = new RouteIndex(RouteIndex.handlersInSource("src/routes.js", ROUTES));
  const sast = new Finding({
    findingId: "s1",
    engine: "SAST",
    vulnerabilityType: "sql-injection",
    severity: "high",
    message: "m",
    location: { file: "src/routes.js", line: 3 },
  });
  const dast = (url: string, param: string) =>
    new Finding({
      findingId: `d-${url}-${param}`,
      engine: "DAST",
      vulnerabilityType: "sql-injection",
      severity: "critical",
      message: "m",
      location: { url, param },
    });

  it("gives a bug in a route handler the same identity whether SAST, DAST or both found it", () => {
    const sastOnly = anonymizer.anonymize(new CorrelatedFinding(sast), { routes });
    const dastOnly = anonymizer.anonymize(new CorrelatedFinding(dast("http://localhost:3100/products", "search")), {
      routes,
    });
    const both = new CorrelatedFinding(sast);
    both.addSource(dast("http://localhost:3100/products", "search"), "route-handler");
    const bothAnonymized = anonymizer.anonymize(both, { routes });

    expect(dastOnly.fingerprint).toBe(sastOnly.fingerprint);
    expect(bothAnonymized.fingerprint).toBe(sastOnly.fingerprint);
  });

  it("also matches a router mounted under a prefix, and ignores host and port", () => {
    const mounted = anonymizer.anonymize(new CorrelatedFinding(dast("http://127.0.0.1:8080/api/products", "search")), {
      routes,
    });
    expect(mounted.fingerprint).toBe(anonymizer.anonymize(new CorrelatedFinding(sast), { routes }).fingerprint);
  });

  it("falls back to the URL when no handler reads that parameter", () => {
    const page = anonymizer.anonymize(new CorrelatedFinding(dast("http://localhost:3100/products", "page")), { routes });
    const sastOnly = anonymizer.anonymize(new CorrelatedFinding(sast), { routes });
    expect(page.fingerprint).not.toBe(sastOnly.fingerprint);
  });

  it("uses the code on the line for code outside any handler", () => {
    const helper = new Finding({ ...sast.toJSON(), findingId: "s2", location: { file: "src/db.js", line: 1 } });
    const a = anonymizer.anonymize(new CorrelatedFinding(helper), {
      routes,
      source: SourceLines.fromText({ "src/db.js": "db.exec(sql);\n" }),
    });
    const moved = new Finding({ ...helper.toJSON(), location: { file: "src/db.js", line: 3 } });
    const b = anonymizer.anonymize(new CorrelatedFinding(moved), {
      routes,
      source: SourceLines.fromText({ "src/db.js": "\n\ndb.exec(sql);\n" }),
    });
    expect(a.fingerprint).toBe(b.fingerprint);
  });
});
