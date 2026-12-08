import { RouteIndex } from "@aegiscode/core";
import { z } from "zod";
import { BaseTool } from "./BaseTool.js";
import { countBySeverity, describeCounts, describeFindings, FindingSchema, mostSevereFirst } from "./findings.js";
import type { ToolContext } from "./ToolContext.js";

const MAX_FINDINGS = 100;

const Input = z.object({
  targetUrl: z
    .url({ protocol: /^https?$/ })
    .describe("Base URL of the RUNNING app to attack, e.g. http://localhost:3000. Start the app first."),
  paths: z
    .array(z.string().min(1))
    .max(50)
    .optional()
    .describe(
      'Routes to attack, with example query parameters, e.g. ["/products?search=apple", "/greet?name=bob"]. ' +
        "ZAP also crawls links it finds, but routes no page links to are only found if listed here. " +
        "When left out, the GET routes declared in the project's code are used.",
    ),
  allowRemoteTarget: z
    .boolean()
    .optional()
    .describe(
      "Default false: only localhost and private-network targets are allowed. Set true only when the user " +
        "explicitly asks to scan a public app they own.",
    ),
});

const Output = z.object({
  target: z.string(),
  durationMs: z.number(),
  total: z.number().int(),
  counts: z.object({
    critical: z.number().int(),
    high: z.number().int(),
    medium: z.number().int(),
    low: z.number().int(),
    info: z.number().int(),
  }),
  findings: z
    .array(FindingSchema)
    .describe(`Most severe first, at most ${MAX_FINDINGS}. Use get_findings for the rest.`),
  warnings: z.array(z.string()).describe("Problems that may make the scan incomplete. Tell the user about them."),
});

/** DAST scan of a running local app with OWASP ZAP in Docker (FR-03, FR-04, FR-15). */
export class ScanDynamicTool extends BaseTool<typeof Input, typeof Output> {
  readonly name = "scan_dynamic";
  readonly title = "Attack a running app (DAST)";
  readonly description =
    "Runs a targeted dynamic security scan (OWASP ZAP in Docker) against a RUNNING web app: crawls it, then " +
    "sends real SQL injection, cross-site scripting (reflected, stored, DOM), path traversal, OS command " +
    "injection, code and template injection, and open redirect attacks to its parameters and URL paths. Returns the " +
    "vulnerable URL + parameter, severity and a fix hint, and saves them for get_findings. Takes about 3 to 8 " +
    "minutes. Needs Docker. Only scans localhost/private-network apps unless allowRemoteTarget is set. Pass the " +
    "app's routes in `paths` for best results; without them, routes found in the project's code are used.";
  readonly inputSchema = Input;
  readonly outputSchema = Output;
  override readonly annotations = { readOnlyHint: false, destructiveHint: false, openWorldHint: true };

  protected async execute(input: z.infer<typeof Input>, context: ToolContext): Promise<z.infer<typeof Output>> {
    // Without explicit paths, seed the scan with the routes declared in the project's code, so
    // routes that no page links to are attacked too.
    const paths = input.paths ?? (await RouteIndex.buildForProject(context.projectDir).catch(() => RouteIndex.empty)).seedPaths();
    const result = await context.pipeline.performDynamicScan(input.targetUrl, {
      paths,
      allowRemoteTarget: input.allowRemoteTarget,
    });
    const findings = mostSevereFirst(result.findings);
    return {
      target: result.target,
      durationMs: result.durationMs,
      total: findings.length,
      counts: countBySeverity(findings),
      findings: findings.slice(0, MAX_FINDINGS),
      warnings: result.warnings,
    };
  }

  protected override summarize(output: z.infer<typeof Output>): string {
    const duration = `${Math.round(output.durationMs / 1000)}s`;
    const lines =
      output.total === 0
        ? [`No vulnerabilities found in ${output.target} (${duration}).`]
        : [
            `Found ${output.total} security issue(s) (${describeCounts(output.counts)}) in ${output.target} (${duration}):`,
            ...describeFindings(output.findings),
          ];
    if (output.total > output.findings.length) {
      lines.push(`Only the ${output.findings.length} most severe are listed; call get_findings for the rest.`);
    }
    for (const warning of output.warnings) lines.push(`Warning: ${warning}`);
    return lines.join("\n");
  }
}
