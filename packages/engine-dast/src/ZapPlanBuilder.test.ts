import { describe, expect, it } from "vitest";
import { ZapPlanBuilder } from "./ZapPlanBuilder.js";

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
  it("attacks with the four targeted rules only, within the time cap", () => {
    const active = build().jobs.find((job: { type: string }) => job.type === "activeScan");
    expect(active.parameters.maxScanDurationInMins).toBe(5);
    expect(active.policyDefinition.defaultThreshold).toBe("off");
    expect(active.policyDefinition.rules.map((rule: { id: number }) => rule.id)).toEqual([40018, 40012, 40014, 6]);
  });

  it("keeps the crawl on the target and writes a traditional-json report", () => {
    const plan = build();
    expect(plan.env.contexts[0].includePaths).toEqual(["http://localhost:3100.*"]);
    expect(plan.jobs.map((job: { type: string }) => job.type)).toEqual([
      "spider",
      "passiveScan-wait",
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
