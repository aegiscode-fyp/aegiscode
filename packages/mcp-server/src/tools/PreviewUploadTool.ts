import { z } from "zod";
import { BaseTool } from "./BaseTool.js";
import type { ToolContext } from "./ToolContext.js";
import { clientFromEnv, NOT_CONFIGURED, payloadOptions } from "./upload.js";

const Input = z.object({
  redactPaths: z
    .boolean()
    .default(false)
    .describe("Strict mode: send a keyed hash of each file path instead of the path (FR-10)"),
});

const Output = z.object({
  previewId: z.string().describe("Pass to upload_findings to send exactly this payload"),
  endpoint: z.string().nullable().describe("Where it would be sent; null when no platform is configured"),
  findingCount: z.number().int(),
  payload: z.record(z.string(), z.unknown()).describe("The exact JSON body that would be sent"),
  warnings: z.array(z.string()),
});

/** FR-11 / UC-04 step 7: shows exactly what would leave the machine. Sends nothing. */
export class PreviewUploadTool extends BaseTool<typeof Input, typeof Output> {
  readonly name = "preview_upload";
  readonly title = "Preview what would be sent to the dashboard";
  readonly description =
    "Shows the exact anonymized data that upload_findings would send to the AegisCode dashboard for the " +
    "latest scans: vulnerability types, severities, engines, confidence, CWE/OWASP, rule ids, fingerprints " +
    "project-relative file + line, and keyed hashes of attacked pages; never code, messages, secrets, query " +
    "strings, page names or absolute paths. Sends " +
    "nothing. Show the payload to the user and ask whether to send it before calling upload_findings.";
  readonly inputSchema = Input;
  readonly outputSchema = Output;
  override readonly annotations = { readOnlyHint: true, openWorldHint: false };

  protected async execute(input: z.infer<typeof Input>, context: ToolContext): Promise<z.infer<typeof Output>> {
    const { options, keyNote } = await payloadOptions(context, input.redactPaths);
    const preview = await context.pipeline.previewPayload(options);
    const hashed = input.redactPaths || preview.payload.findings.some((f) => f.location?.endpoint?.startsWith("sha256:"));
    const warnings = [...preview.warnings, ...(keyNote && hashed ? [keyNote] : [])];
    let endpoint: string | null = null;
    try {
      endpoint = clientFromEnv(context)?.endpoint.href ?? null;
      if (!endpoint) warnings.push(NOT_CONFIGURED);
    } catch (error) {
      warnings.push(error instanceof Error ? error.message : String(error));
    }
    return {
      previewId: preview.previewId,
      endpoint,
      findingCount: preview.payload.findings.length,
      payload: preview.payload as unknown as Record<string, unknown>,
      warnings,
    };
  }

  protected override summarize(output: z.infer<typeof Output>): string {
    const json = JSON.stringify(output.payload, null, 2);
    const shown = json.length > 20_000 ? `${json.slice(0, 20_000)}\n... (truncated here; the full payload is in the structured result)` : json;
    return [
      `Nothing has been sent. ${output.findingCount} finding(s) would be sent to ${output.endpoint ?? "(no platform configured)"}.`,
      "This is the exact body:",
      shown,
      ...output.warnings.map((warning) => `Warning: ${warning}`),
      `If the user approves sending exactly this, call upload_findings with previewId "${output.previewId}".`,
    ].join("\n");
  }
}
