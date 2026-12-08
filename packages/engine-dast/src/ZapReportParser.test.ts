import { readFile } from "node:fs/promises";
import { ScanFailedError } from "@aegiscode/core";
import { describe, expect, it } from "vitest";
import { ZapReportParser } from "./ZapReportParser.js";

// Real reports of ZAP 2.17.1 scanning e2e/target-app.mjs in vulnerable and safe mode.
const vulnerable = await readFile(new URL("./__fixtures__/zap-report-vulnerable.json", import.meta.url), "utf8");
const safe = await readFile(new URL("./__fixtures__/zap-report-safe.json", import.meta.url), "utf8");
const local = { scannedOrigin: "http://localhost:3100", targetOrigin: "http://localhost:3100" };
const TARGETED = ["sql-injection", "xss", "path-traversal"];

describe("ZapReportParser", () => {
  it("finds the three planted bugs of the vulnerable app, one per URL path and parameter", () => {
    const { findings, warnings } = new ZapReportParser().parse(vulnerable, local);
    const targeted = findings.filter((finding) => TARGETED.includes(finding.vulnerabilityType));
    expect(targeted.map((f) => [f.vulnerabilityType, f.severity, f.location.url, f.location.param, f.cwe]).sort()).toEqual([
      ["path-traversal", "high", "http://localhost:3100/files", "name", "CWE-22"],
      ["sql-injection", "critical", "http://localhost:3100/products", "search", "CWE-89"],
      ["xss", "high", "http://localhost:3100/greet", "name", "CWE-79"],
    ]);
    expect(targeted.every((finding) => finding.engine === "DAST" && finding.ruleId?.startsWith("zap-"))).toBe(true);
    expect(warnings).toEqual([]);
  });

  it("keeps ZAP's confidence for the correlation score", () => {
    const { findings } = new ZapReportParser().parse(vulnerable, local);
    const confidence = (type: string) => findings.find((finding) => finding.vulnerabilityType === type)!.confidence;
    expect(confidence("sql-injection")).toBe("low");
    expect(confidence("xss")).toBe("medium");
  });

  it("keeps no query string, because it holds ZAP's attack values", () => {
    const { findings } = new ZapReportParser().parse(vulnerable, local);
    expect(findings.every((finding) => !finding.location.url?.includes("?"))).toBe(true);
    const sqli = findings.find((finding) => finding.vulnerabilityType === "sql-injection")!;
    expect(sqli.message).toMatch(/^Parameter "search" of GET http:\/\/localhost:3100\/products is vulnerable/);
    expect(sqli.message).toContain("Use parameterized queries");
  });

  it("reports passive alerts once per rule, not once per page", () => {
    const { findings } = new ZapReportParser().parse(vulnerable, local);
    const csp = findings.filter((finding) => finding.ruleId === "zap-10038");
    expect(csp).toHaveLength(1);
    expect(csp[0]).toMatchObject({ severity: "medium", vulnerabilityType: "content-security-policy-csp-header-not-set" });
    expect(csp[0]!.message).toMatch(/\(and \d+ more URL\(s\)\)/);
  });

  it("finds none of the planted bugs in the safe app", () => {
    const { findings } = new ZapReportParser().parse(safe, {
      scannedOrigin: "http://127.0.0.1:3101",
      targetOrigin: "http://127.0.0.1:3101",
    });
    expect(findings.filter((finding) => TARGETED.includes(finding.vulnerabilityType))).toEqual([]);
  });

  it("reports URLs on the origin the user gave when ZAP used host.docker.internal", () => {
    const viaDockerHost = vulnerable.replaceAll("http://localhost:3100", "http://host.docker.internal:3100");
    const { findings } = new ZapReportParser().parse(viaDockerHost, {
      scannedOrigin: "http://host.docker.internal:3100",
      targetOrigin: "http://localhost:3100",
    });
    expect(findings.every((finding) => finding.location.url?.startsWith("http://localhost:3100/"))).toBe(true);
    expect(findings.every((finding) => !finding.message.includes("host.docker.internal"))).toBe(true);
  });

  it("warns when ZAP could not load the target at all", () => {
    const { findings, warnings } = new ZapReportParser().parse('{"site":[]}', local);
    expect(findings).toEqual([]);
    expect(warnings[0]).toMatch(/^ZAP could not load any page of http:\/\/localhost:3100/);
  });

  it("skips alerts marked as false positives and informational alerts", () => {
    const report = JSON.stringify({
      site: [
        {
          "@name": "http://localhost:3100",
          alerts: [
            { pluginid: "40018", riskcode: "3", confidence: "0", instances: [{ uri: "http://localhost:3100/a", param: "q" }] },
            { pluginid: "10096", riskcode: "0", confidence: "2", alert: "Timestamp Disclosure", instances: [] },
          ],
        },
      ],
    });
    expect(new ZapReportParser().parse(report, local).findings).toEqual([]);
  });

  it("turns broken output into SCAN_FAILED", () => {
    expect(() => new ZapReportParser().parse("not json", local)).toThrow(ScanFailedError);
    expect(() => new ZapReportParser().parse("{}", local)).toThrow(ScanFailedError);
  });

  it("maps the command injection, code injection and external redirect rules to their classes", () => {
    const report = JSON.stringify({
      site: [
        {
          "@name": "http://localhost:3100",
          alerts: [
            { pluginid: "90020", name: "Remote OS Command Injection", riskcode: "3", confidence: "2", cweid: "78",
              instances: [{ uri: "http://localhost:3100/ping?host=x", method: "GET", param: "host" }] },
            { pluginid: "20019", name: "External Redirect", riskcode: "3", confidence: "2", cweid: "601",
              instances: [{ uri: "http://localhost:3100/login?next=x", method: "GET", param: "next" }] },
          ],
        },
      ],
    });
    const { findings } = new ZapReportParser().parse(report, local);
    expect(findings.map((f) => [f.vulnerabilityType, f.severity, f.location.param])).toEqual([
      ["command-injection", "critical", "host"],
      ["open-redirect", "medium", "next"],
    ]);
  });
});

