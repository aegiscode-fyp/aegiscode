import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { DependencyError, type ProcessResult, ProcessRunner, ScanFailedError } from "@aegiscode/core";
import { describe, expect, it } from "vitest";
import { DockerZapRunner, ZAP_IMAGE } from "./DockerZapRunner.js";

type Call = { command: string; args: readonly string[] };

/** Pretends to be Docker. On "docker run" it writes `report` into the mounted folder, like ZAP does. */
class FakeDocker extends ProcessRunner {
  readonly calls: Call[] = [];
  plan = "";

  constructor(
    private readonly options: { running?: boolean; hasImage?: boolean; report?: string; result?: Partial<ProcessResult> } = {},
  ) {
    super();
  }

  override async isAvailable(command: string, args: readonly string[] = []): Promise<boolean> {
    this.calls.push({ command, args });
    if (args[0] === "info") return this.options.running ?? true;
    return this.options.hasImage ?? true;
  }

  override async run(command: string, args: readonly string[]): Promise<ProcessResult> {
    this.calls.push({ command, args });
    const mount = args[args.indexOf("-v") + 1];
    if (args[0] === "run" && mount) {
      const hostDir = mount.split(":/zap/wrk")[0]!;
      this.plan = await readFile(join(hostDir, "plan.yaml"), "utf8");
      if (this.options.report !== undefined) await writeFile(join(hostDir, "zap-report.json"), this.options.report);
    }
    return { exitCode: 0, stdout: "", stderr: "", timedOut: false, ...this.options.result };
  }
}

describe("DockerZapRunner", () => {
  it("reports a stopped Docker as DEPENDENCY_UNAVAILABLE", async () => {
    await expect(new DockerZapRunner(new FakeDocker({ running: false })).checkDockerStatus()).rejects.toBeInstanceOf(
      DependencyError,
    );
  });

  it("pulls the pinned ZAP image when it is missing", async () => {
    const docker = new FakeDocker({ hasImage: false });
    await new DockerZapRunner(docker).checkDockerStatus();
    expect(docker.calls.at(-1)).toEqual({ command: "docker", args: ["pull", ZAP_IMAGE] });
  });

  it("on Linux shares the host network and keeps localhost", async () => {
    const docker = new FakeDocker({ report: '{"site":[]}' });
    const result = await new DockerZapRunner(docker, undefined, "linux").run("http://localhost:3100/", []);
    const args = docker.calls[0]!.args;
    expect(args.join(" ")).toContain("--network host");
    expect(args).toContain(ZAP_IMAGE);
    expect(args).toEqual(expect.arrayContaining(["zap.sh", "-cmd", "-silent", "-autorun", "/zap/wrk/plan.yaml"]));
    expect(result).toEqual({ report: '{"site":[]}', scannedOrigin: "http://localhost:3100", warnings: [] });
    expect(docker.plan).toContain('"http://localhost:3100/"');
  });

  it("on Docker Desktop reaches localhost through host.docker.internal", async () => {
    const docker = new FakeDocker({ report: '{"site":[]}' });
    const result = await new DockerZapRunner(docker, undefined, "darwin").run("http://127.0.0.1:3100/", [
      "http://127.0.0.1:3100/greet?name=a",
    ]);
    expect(docker.calls[0]!.args.join(" ")).toContain("--add-host host.docker.internal:host-gateway");
    expect(docker.plan).toContain("http://host.docker.internal:3100/greet?name=a");
    expect(result.scannedOrigin).toBe("http://host.docker.internal:3100");
  });

  it("passes ZAP's plan warnings on", async () => {
    const stdout =
      "Job report finished\nAutomation plan warnings:\n\tJob spider error accessing URL http://localhost:3100/x " +
      "status code returned : 404 expected 200\n";
    const docker = new FakeDocker({ report: '{"site":[]}', result: { exitCode: 2, stdout } });
    const result = await new DockerZapRunner(docker, undefined, "linux").run("http://localhost:3100/x", []);
    expect(result.warnings).toEqual([
      "ZAP: Job spider error accessing URL http://localhost:3100/x status code returned : 404 expected 200",
    ]);
  });

  it("turns a missing report into SCAN_FAILED", async () => {
    const docker = new FakeDocker({ result: { exitCode: 1, stdout: "Job spider failed" } });
    await expect(new DockerZapRunner(docker, undefined, "linux").run("http://localhost:3100/", [])).rejects.toThrow(
      new ScanFailedError("ZAP exited with code 1 without writing a report: Job spider failed"),
    );
  });

  it("stops the container when ZAP runs too long", async () => {
    const docker = new FakeDocker({ result: { timedOut: true } });
    await expect(new DockerZapRunner(docker, undefined, "linux").run("http://localhost:3100/", [])).rejects.toBeInstanceOf(
      ScanFailedError,
    );
    expect(docker.calls.at(-1)?.args.slice(0, 2)).toEqual(["rm", "-f"]);
  });

  it("encodes seed URLs that ZAP would reject", async () => {
    const docker = new FakeDocker({ report: '{"site":[]}' });
    await new DockerZapRunner(docker, undefined, "linux").run("http://localhost:3100/", [
      'http://localhost:3100/items?filter={"a":1}',
    ]);
    expect(docker.plan).toContain('"http://localhost:3100/items?filter=%7B%22a%22:1%7D"');
  });

  it("skips a seed that is not a URL with a warning instead of failing the scan", async () => {
    const docker = new FakeDocker({ report: '{"site":[]}' });
    const result = await new DockerZapRunner(docker, undefined, "linux").run("http://localhost:3100/", [
      "http://localhost:3100/ok",
      "::not a url::",
    ]);
    expect(docker.plan).toContain('"http://localhost:3100/ok"');
    expect(docker.plan).not.toContain("not a url");
    expect(result.warnings).toEqual(['Skipped seed URL "::not a url::": it is not a valid URL.']);
  });

  it("blocks the browser's own service hosts, so the scan never reaches the internet", async () => {
    const docker = new FakeDocker({ report: '{"site":[]}' });
    await new DockerZapRunner(docker, undefined, "linux").run("http://localhost:3100/", []);
    const args = docker.calls[0]!.args.join(" ");
    expect(args).toContain("--add-host firefox.settings.services.mozilla.com:127.0.0.1");
    expect(args).toContain("--add-host incoming.telemetry.mozilla.org:127.0.0.1");
    expect(args).toContain("--add-host zap:127.0.0.1");
  });
});

