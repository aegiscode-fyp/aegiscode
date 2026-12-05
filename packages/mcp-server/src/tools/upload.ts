import { IngestClient, InvalidInputError, loadPathKey, type PayloadOptions } from "@aegiscode/core";
import type { ToolContext } from "./ToolContext.js";

const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/**
 * The same options for the preview and the upload, so the same results give the same
 * previewId. URL paths and parameter names of dynamic findings are sent as keyed hashes, so
 * the dashboard can tell pages apart without learning their names (SRS FR-10). Clear text
 * needs the server setting AEGISCODE_SEND_ENDPOINTS=1; an agent cannot switch it on.
 */
export async function payloadOptions(
  context: ToolContext,
  redactPaths: boolean,
): Promise<{ options: PayloadOptions; keyNote?: string }> {
  const key = await loadPathKey(context.projectDir, context.env.AEGISCODE_PATH_KEY);
  const options: PayloadOptions = {
    projectDir: context.projectDir,
    source: "mcp",
    scannerVersion: context.server.version,
    hashKey: key.key,
    redactPaths,
    endpoints: context.env.AEGISCODE_SEND_ENDPOINTS === "1" ? "plain" : "hashed",
  };
  const commit = (context.env.AEGISCODE_COMMIT ?? context.env.GITHUB_SHA)?.trim().toLowerCase();
  if (commit && COMMIT.test(commit)) options.commit = commit;
  const keyNote =
    key.from === "file"
      ? `Hashed values use the key in .aegiscode/path-key${key.created ? " (just created)" : ""}. Set the same ` +
        "AEGISCODE_PATH_KEY everywhere this project is uploaded from (e.g. as a CI secret), or the same page or " +
        "file gets a different hash on each computer."
      : undefined;
  return { options, keyNote };
}

/** The ingest client from AEGISCODE_URL / AEGISCODE_API_KEY, or undefined when they are not set. */
export function clientFromEnv(context: ToolContext): IngestClient | undefined {
  const config = IngestClient.configFromEnv(context.env);
  return config ? new IngestClient(config) : undefined;
}

export const NOT_CONFIGURED =
  "Uploading needs AEGISCODE_URL (the dashboard address) and AEGISCODE_API_KEY (the project key from the " +
  "dashboard) in the environment of the AegisCode MCP server.";

export function requireClient(context: ToolContext): IngestClient {
  const client = clientFromEnv(context);
  if (!client) throw new InvalidInputError(NOT_CONFIGURED);
  return client;
}
