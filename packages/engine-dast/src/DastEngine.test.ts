import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { TargetUnreachableError } from "@aegiscode/core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DastEngine } from "./DastEngine.js";
import { DockerZapRunner, type ZapRunResult } from "./DockerZapRunner.js";

/** Returns a fixed report, so no Docker or ZAP is needed. */
class FixedRunner extends DockerZapRunner {
  readonly calls: { target: string; seeds: readonly string[] }[] = [];
  constructor(private readonly result: ZapRunResult) {
    super();
  }
  override async checkDockerStatus(): Promise<void> {}
  override async run(target: string, seeds: readonly string[]): Promise<ZapRunResult> {
    this.calls.push({ target, seeds });
    return this.result;
  }
}

let server: Server;
let target: string;

beforeAll(async () => {
  server = createServer((_req, res) => res.writeHead(404).end());
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  target = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
});
afterAll(() => new Promise<void>((resolve) => server.close(() => resolve())));

describe("DastEngine", () => {
  it("scans a reachable target and adds ZAP's warnings to the parser's", async () => {
    const runner = new FixedRunner({
      report: '{"site":[]}',
      scannedOrigin: new URL(target).origin,
      warnings: ["ZAP: Job spider error accessing URL"],
    });
    const result = await new DastEngine({ runner }).scan(target, { seedUrls: [`${target}greet?name=a`] });
    expect(runner.calls).toEqual([{ target, seeds: [`${target}greet?name=a`] }]);
    expect(result.warnings[0]).toBe("ZAP: Job spider error accessing URL");
    expect(result.warnings[1]).toMatch(/^ZAP could not load any page/);
  });

  it("reports a target that does not answer as TARGET_UNREACHABLE before starting ZAP", async () => {
    const runner = new FixedRunner({ report: "{}", scannedOrigin: "", warnings: [] });
    const engine = new DastEngine({ runner, reachabilityTimeoutMs: 1000 });
    await expect(engine.scan("http://127.0.0.1:1/")).rejects.toBeInstanceOf(TargetUnreachableError);
    expect(runner.calls).toEqual([]);
  });

  // Real ZAP in Docker against e2e/target-app.mjs. Run with: AEGISCODE_E2E=1 npm test -w @aegiscode/engine-dast
  it.runIf(process.env.AEGISCODE_E2E === "1")(
    "finds the planted bugs with the real ZAP, and none in the safe app",
    async () => {
      const { spawn } = await import("node:child_process");
      const app = (mode: string, port: number) =>
        spawn(process.execPath, [new URL("../e2e/target-app.mjs", import.meta.url).pathname, mode, String(port)]);
      const apps = [app("vulnerable", 3190), app("safe", 3191)];
      try {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        const engine = new DastEngine();
        await engine.checkPrerequisites();
        const types = async (url: string) => (await engine.scan(url)).findings.map((f) => f.vulnerabilityType);
        expect(await types("http://localhost:3190/")).toEqual(
          expect.arrayContaining(["sql-injection", "xss", "path-traversal"]),
        );
        const safeTypes = await types("http://localhost:3191/");
        expect(safeTypes.filter((type) => ["sql-injection", "xss", "path-traversal"].includes(type))).toEqual([]);
      } finally {
        for (const child of apps) child.kill();
      }
    },
    900_000,
  );
});
