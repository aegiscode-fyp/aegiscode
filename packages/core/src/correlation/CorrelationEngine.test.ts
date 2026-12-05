import { describe, expect, it } from "vitest";
import { Finding, type FindingProps } from "../domain/Finding.js";
import { CorrelationEngine } from "./CorrelationEngine.js";
import { RouteIndex } from "./RouteIndex.js";

const ROUTES = `router.get("/products", (req, res) => {
  const search = req.query.search;
  db.query("SELECT * FROM p WHERE name = '" + search + "'");
});
router.get("/greet", (req, res) => {
  res.send("<h1>" + req.query.name + "</h1>");
});
`;
const routes = new RouteIndex(RouteIndex.handlersInSource("src/routes.js", ROUTES));

function finding(props: Partial<FindingProps> & Pick<FindingProps, "findingId" | "engine">): Finding {
  return new Finding({
    vulnerabilityType: "sql-injection",
    severity: "high",
    message: `${props.engine} message`,
    location: {},
    ...props,
  });
}

const sastSqli = finding({
  findingId: "s1",
  engine: "SAST",
  severity: "high",
  confidence: "high",
  message: "SQL query built from request input. Use placeholders.",
  location: { file: "src/routes.js", line: 3, column: 3 },
  ruleId: "aegiscode.javascript.sql-injection.tainted-query",
  cwe: "CWE-89",
});
const dastSqli = finding({
  findingId: "d1",
  engine: "DAST",
  severity: "critical",
  confidence: "medium",
  location: { url: "http://localhost:3000/products", param: "search" },
  ruleId: "zap-40018",
  cwe: "CWE-89",
});

describe("CorrelationEngine", () => {
  const engine = new CorrelationEngine();

  it("merges a DAST hit with the SAST finding in the same route handler", () => {
    const [merged, ...rest] = engine.correlate([sastSqli, dastSqli], routes);

    expect(rest).toEqual([]);
    expect(merged!.toJSON()).toMatchObject({
      vulnerabilityType: "sql-injection",
      severity: "critical",
      reportingEngines: ["SAST", "DAST"],
      confidenceScore: 0.92,
      message: "SQL query built from request input. Use placeholders.",
      locations: [
        { file: "src/routes.js", line: 3, column: 3 },
        { url: "http://localhost:3000/products", param: "search" },
      ],
      ruleIds: ["aegiscode.javascript.sql-injection.tainted-query", "zap-40018"],
      cwe: "CWE-89",
      matchedBy: ["route-handler"],
    });
    expect(merged!.location).toBe("src/routes.js:3");
  });

  it("keeps them apart without the route index", () => {
    expect(engine.correlate([sastSqli, dastSqli])).toHaveLength(2);
  });

  it("does not merge different vulnerability types", () => {
    const dastXss = finding({ ...dastSqli, findingId: "d2", vulnerabilityType: "xss" });
    expect(engine.correlate([sastSqli, dastXss], routes)).toHaveLength(2);
  });

  it("does not merge when the handler never reads the attacked parameter", () => {
    const other = finding({ ...dastSqli, findingId: "d3", location: { url: "http://localhost:3000/products", param: "page" } });
    expect(engine.correlate([sastSqli, other], routes)).toHaveLength(2);
  });

  it("does not merge a SAST finding outside the route's handler", () => {
    const elsewhere = finding({ ...sastSqli, findingId: "s2", location: { file: "src/routes.js", line: 6 } });
    expect(engine.correlate([elsewhere, dastSqli], routes)).toHaveLength(2);
  });

  it("does not guess when two files serve the same route", () => {
    const twoApps = new RouteIndex([
      ...RouteIndex.handlersInSource("src/routes.js", ROUTES),
      ...RouteIndex.handlersInSource("admin/routes.js", ROUTES),
    ]);
    const admin = finding({ ...sastSqli, findingId: "s3", location: { file: "admin/routes.js", line: 3 } });
    expect(engine.correlate([sastSqli, admin, dastSqli], twoApps)).toHaveLength(3);
  });

  it("merges the same type at the same file and line (SAST and IAST)", () => {
    const iast = finding({ findingId: "i1", engine: "IAST", location: { file: "src/routes.js", line: 3 } });
    const [merged] = engine.correlate([sastSqli, iast]);
    expect(merged!.reportingEngines).toEqual(["SAST", "IAST"]);
    expect(merged!.toJSON().matchedBy).toEqual(["same-location"]);
  });

  it("merges two ZAP rules on the same URL and parameter", () => {
    const reflected = finding({
      findingId: "x1",
      engine: "DAST",
      vulnerabilityType: "xss",
      confidence: "medium",
      location: { url: "http://localhost:3000/greet", param: "name" },
      ruleId: "zap-40012",
    });
    const persistent = finding({ ...reflected, findingId: "x2", confidence: "high", ruleId: "zap-40014" });
    const [merged, ...rest] = engine.correlate([reflected, persistent]);

    expect(rest).toEqual([]);
    expect(merged!.reportingEngines).toEqual(["DAST"]);
    // One engine counts once, with its most confident finding.
    expect(merged!.confidenceScore).toBe(0.8);
    expect(merged!.toJSON().ruleIds).toEqual(["zap-40012", "zap-40014"]);
  });

  it("joins a chain: IAST = SAST (same line) and SAST = DAST (route)", () => {
    const iast = finding({ findingId: "i1", engine: "IAST", confidence: "high", location: { file: "src/routes.js", line: 3 } });
    const [merged, ...rest] = engine.correlate([dastSqli, iast, sastSqli], routes);

    expect(rest).toEqual([]);
    expect(merged!.reportingEngines).toEqual(["SAST", "DAST", "IAST"]);
    expect(merged!.toJSON().matchedBy).toEqual(["route-handler", "same-location"]);
    expect(merged!.confidenceScore).toBe(0.98);
  });

  it("gives the same result for any input order", () => {
    const xss = finding({ findingId: "s9", engine: "SAST", vulnerabilityType: "xss", location: { file: "src/routes.js", line: 6 } });
    const forward = engine.correlate([sastSqli, dastSqli, xss], routes).map((f) => f.toJSON());
    const backward = engine.correlate([xss, dastSqli, sastSqli], routes).map((f) => f.toJSON());
    expect(backward).toEqual(forward);
  });

  it("returns the most severe first and a single-engine finding unchanged (UC-04 A1)", () => {
    const low = finding({ findingId: "w1", engine: "SAST", vulnerabilityType: "weak-crypto", severity: "low", location: { file: "a.js", line: 1 } });
    const result = engine.correlate([low, sastSqli]);

    expect(result.map((f) => f.vulnerabilityType)).toEqual(["sql-injection", "weak-crypto"]);
    expect(result[1]!.toJSON()).toMatchObject({ reportingEngines: ["SAST"], confidenceScore: 0.5, matchedBy: [] });
  });

  it("counts a finding given twice only once", () => {
    expect(engine.correlate([sastSqli, sastSqli])[0]!.sources).toHaveLength(1);
  });

  it("isDuplicate uses the same rules", () => {
    expect(engine.isDuplicate(sastSqli, dastSqli, routes)).toBe(true);
    expect(engine.isDuplicate(sastSqli, dastSqli)).toBe(false);
    expect(engine.matchRules).toEqual(["same-location", "route-handler"]);
  });
});
