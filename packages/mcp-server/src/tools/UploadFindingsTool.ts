import { InvalidInputError } from "@aegiscode/core";
import { z } from "zod";
import { BaseTool } from "./BaseTool.js";
import type { ToolContext } from "./ToolContext.js";
import { payloadOptions, requireClient } from "./upload.js";

const Input = z.object({
  previewId: z
    .string()
    .regex(/^[0-9a-f]{16}$/)
    .describe("The previewId of the preview_upload result the user approved"),
  redactPaths: z.boolean().default(false).describe("Must match the value used for the preview"),
});

const Output = z.object({
  endpoint: z.string(),
  submissionId: z.string(),
  received: z.number().int(),
  new: z.number().int(),
  fixed: z.number().int(),
  reopened: z.number().int(),
  replayed: z.boolean().describe("True when the platform already had these results and nothing was stored again"),
});

/**
 * UC-04 steps 8-10 (FR-12): sends the previewed anonymized payload to the dashboard. Refuses
 * when the results changed since the preview, so only what the user saw is ever sent. A
 * failed upload leaves the local results as they are (NFR-10).
 */
export class UploadFindingsTool extends BaseTool<typeof Input, typeof Output> {
  readonly name = "upload_findings";
  readonly title = "Send the previewed findings to the dashboard";
  readonly description =
    "Sends the anonymized findings shown by preview_upload to the AegisCode dashboard. Only call it after the " +
    "user has seen that preview and clearly approved sending it; pass its previewId. If the results changed " +
    "since the preview, nothing is sent and you must preview again.";
  readonly inputSchema = Input;
  readonly outputSchema = Output;
  override readonly annotations = {
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: true,
  };

  protected async execute(input: z.infer<typeof Input>, context: ToolContext): Promise<z.infer<typeof Output>> {
    const client = requireClient(context);
    const { options } = await payloadOptions(context, input.redactPaths);
    const preview = await context.pipeline.previewPayload(options);
    if (preview.previewId !== input.previewId) {
      throw new InvalidInputError(
        "The results changed since that preview, so nothing was sent. Call preview_upload again and show the " +
          "new payload to the user before sending.",
      );
    }
    const receipt = await context.pipeline.transmit(preview, client);
    return { endpoint: client.endpoint.href, ...receipt };
  }

  protected override summarize(output: z.infer<typeof Output>): string {
    const replay = output.replayed ? " The dashboard already had these results, so nothing was stored twice." : "";
    return (
      `Sent ${output.received} finding(s) to ${output.endpoint} (submission ${output.submissionId}): ` +
      `${output.new} new, ${output.fixed} fixed, ${output.reopened} reopened.${replay}`
    );
  }
}
