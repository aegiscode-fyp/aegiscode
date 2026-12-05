import { ENGINE_TYPES, SEVERITIES } from "@aegiscode/core";
import { z } from "zod";
import { BaseTool } from "./BaseTool.js";
import { CorrelatedFindingSchema, correlatedJson, describeCorrelated } from "./findings.js";
import type { ToolContext } from "./ToolContext.js";

const Input = z.object({
  engine: z.enum(ENGINE_TYPES).optional().describe("Only findings this engine reported (alone or with others)"),
  minSeverity: z.enum(SEVERITIES).optional().describe("Only findings at least this severe"),
  limit: z.number().int().min(1).max(200).default(50).describe("Maximum number of findings to return"),
});

const Output = z.object({
  total: z.number().int().describe("Number of correlated findings that match the filters"),
  engineFindings: z.number().int().describe("Stored engine findings before duplicates were merged"),
  findings: z.array(CorrelatedFindingSchema).describe("Most severe first, then most confident; at most `limit`"),
});

/**
 * Returns the stored results of the latest scans without scanning again (FR-16), correlated
 * across engines (FR-08, UC-04 steps 1-4).
 */
export class GetFindingsTool extends BaseTool<typeof Input, typeof Output> {
  readonly name = "get_findings";
  readonly title = "Get stored security findings";
  readonly description =
    "Returns the security findings saved by the latest scan of each engine (scan_static, scan_dynamic), " +
    "without scanning again. Findings of different engines about the same vulnerability are merged into one, " +
    "with every location and the engines that reported it; a vulnerability confirmed by more engines has a " +
    "higher confidenceScore. Most severe first. Filter by engine and minimum severity. Use it to triage or " +
    "fix issues after scanning.";
  readonly inputSchema = Input;
  readonly outputSchema = Output;
  override readonly annotations = { readOnlyHint: true, openWorldHint: false };

  protected async execute(input: z.infer<typeof Input>, context: ToolContext): Promise<z.infer<typeof Output>> {
    const result = await context.pipeline.getCorrelatedFindings({
      engine: input.engine,
      minSeverity: input.minSeverity,
    });
    return {
      total: result.findings.length,
      engineFindings: result.engineFindings,
      findings: result.findings.slice(0, input.limit).map(correlatedJson),
    };
  }

  protected override summarize(output: z.infer<typeof Output>): string {
    if (output.total === 0) {
      return "No stored findings match. Run scan_static first if the project has not been scanned.";
    }
    return [
      `${output.total} finding(s) after merging duplicates across engines (${output.engineFindings} engine ` +
        `finding(s) stored), showing ${output.findings.length}:`,
      ...describeCorrelated(output.findings, output.findings.length),
    ].join("\n");
  }
}
