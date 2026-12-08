import { describe, expect, it } from "vitest";
import { toZapUri, ZapPlanBuilder } from "./ZapPlanBuilder.js";

const build = (seedUrls: string[] = []) =>
  JSON.parse(
    new ZapPlanBuilder().build({
      targetUrl: "http://localhost:3100/",
      seedUrls,
      workDir: "/zap/wrk",
      spiderMinutes: 1,
      passiveScanMinutes: 1,
      activeScanMinutes: 5,
    }),
  );

describe("ZapPlanBuilder", () => {
  it("attacks with the targeted rules only, within the time cap", () => {
    const active = build().jobs.find((job: { type: string }) => job.type === "activeScan");
    expect(active.parameters.maxScanDurationInMins).toBe(5);
    expect(active.parameters.threadPerHost).toBe(2);
    expect(active.policyDefinition.defaultThreshold).toBe("off");
    expect(active.policyDefinition.rules.map((rule: { id: number }) => rule.id)).toEqual([40018, 40012, 40014, 40026, 6, 90020, 90019, 90035, 20019]);
  });

  it("attacks URL path segments as well as query strings and bodies", () => {
    const config = build().jobs.find((job: { type: string }) => job.type === "activeScan-config");
    expect(config.inputVectors.urlPath).toBe(true);
    expect(config.inputVectors.urlQueryStringAndDataDrivenNodes.enabled).toBe(true);
    expect(config.inputVectors.postData.enabled).toBe(true);
  });

  it("keeps the crawl on the target and writes a traditional-json report", () => {
    const plan = build();
    expect(plan.env.contexts[0].includePaths).toEqual(["http://localhost:3100.*"]);
    expect(plan.jobs.map((job: { type: string }) => job.type)).toEqual([
      "spider",
      "passiveScan-wait",
      "activeScan-config",
      "activeScan",
      "report",
    ]);
    expect(plan.jobs.at(-1).parameters).toEqual({
      template: "traditional-json",
      reportDir: "/zap/wrk",
      reportFile: "zap-report",
    });
  });

  it("requests the seed URLs before crawling", () => {
    const plan = build(["http://localhost:3100/greet?name=a"]);
    expect(plan.jobs[0]).toEqual({
      type: "requestor",
      requests: [{ url: "http://localhost:3100/greet?name=a", method: "GET" }],
    });
  });
});

describe("toZapUri", () => {
  it("encodes characters ZAP's strict parser rejects, such as JSON in a query", () => {
    expect(toZapUri('http://127.0.0.1:4000/cases/V043?filter={"color":"red"}')).toBe(
      "http://127.0.0.1:4000/cases/V043?filter=%7B%22color%22:%22red%22%7D",
    );
    expect(toZapUri("http://localhost:3100/search?q=a|b^c&ids[]=1")).toBe(
      "http://localhost:3100/search?q=a%7Cb%5Ec&ids%5B%5D=1",
    );
  });

  it("keeps valid URLs and existing escapes as they are", () => {
    const url = "http://localhost:3100/greet?name=a%20b&x=(1)&y=@:,;";
    expect(toZapUri(url)).toBe(url);
    expect(toZapUri("http://localhost:3100/a%2Fb")).toBe("http://localhost:3100/a%2Fb");
  });

  it("escapes a % that does not start an escape", () => {
    expect(toZapUri("http://localhost:3100/off?pct=50%")).toBe("http://localhost:3100/off?pct=50%25");
  });

  it("encodes the path and fragment too, and keeps credentials and port", () => {
    expect(toZapUri("http://u:p@localhost:3100/a{b}/c#x{y}")).toBe("http://u:p@localhost:3100/a%7Bb%7D/c#x%7By%7D");
  });

  it("throws on text that is not a URL", () => {
    expect(() => toZapUri("not a url")).toThrow();
  });
});
