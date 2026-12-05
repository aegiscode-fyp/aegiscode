import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { InvalidInputError, UploadFailedError } from "../errors.js";
import { IngestClient } from "./IngestClient.js";
import type { IngestPayload } from "./IngestPayload.js";

const KEY = "aegis_k3j9x2ab_0123456789abcdefghijABCDEFGHIJ_-0123456789ab";
const payload: IngestPayload = {
  schemaVersion: "1.0",
  submissionId: "7d9f2c1e-4b8a-8f6e-9c3d-2a1b0e5f8c47",
  scan: {
    startedAt: "2026-12-04T10:00:00.000Z",
    finishedAt: "2026-12-04T10:01:00.000Z",
    source: "mcp",
    scope: "full",
    engines: ["SAST"],
    incompleteEngines: [],
    scannerVersion: "0.1.0",
  },
  findings: [],
};

let server: Server | undefined;
afterEach(() => server?.close());

/** A stand-in for the platform's ingest endpoint on 127.0.0.1. */
async function platform(
  answer: (req: IncomingMessage, body: string) => { status: number; body?: unknown; headers?: Record<string, string> },
): Promise<{ url: string; requests: { path: string; headers: IncomingMessage["headers"]; body: string }[] }> {
  const requests: { path: string; headers: IncomingMessage["headers"]; body: string }[] = [];
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      requests.push({ path: req.url ?? "", headers: req.headers, body });
      const reply = answer(req, body);
      res.writeHead(reply.status, { "Content-Type": "application/json", ...reply.headers });
      res.end(reply.body === undefined ? "" : JSON.stringify(reply.body));
    });
  });
  await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
  return { url: `http://127.0.0.1:${(server!.address() as AddressInfo).port}`, requests };
}

describe("IngestClient", () => {
  it("posts the payload with the key and returns the receipt", async () => {
    const receipt = { submissionId: payload.submissionId, received: 0, new: 0, fixed: 2, reopened: 0 };
    const fake = await platform(() => ({ status: 201, body: receipt }));

    const result = await new IngestClient({ url: fake.url, apiKey: KEY }).send(payload);

    expect(result).toEqual({ ...receipt, replayed: false });
    expect(fake.requests).toHaveLength(1);
    expect(fake.requests[0]!.path).toBe("/api/v1/ingest");
    expect(fake.requests[0]!.headers.authorization).toBe(`Bearer ${KEY}`);
    expect(fake.requests[0]!.headers["content-type"]).toBe("application/json");
    expect(JSON.parse(fake.requests[0]!.body)).toEqual(payload);
  });

  it.each([
    [401, {}, /rejected the API key/],
    [422, { error: { code: "invalid_payload", message: "Bad finding.", details: [{ loc: ["findings", 0, "cwe"] }] } }, /invalid\. Bad finding\. Fields: findings\.0\.cwe/],
    [500, {}, /HTTP 500/],
  ])("turns HTTP %i into UPLOAD_FAILED without the key", async (status, body, message) => {
    const fake = await platform(() => ({ status, body }));
    const error = await new IngestClient({ url: fake.url, apiKey: KEY }).send(payload).catch((e) => e);

    expect(error).toBeInstanceOf(UploadFailedError);
    expect(error.code).toBe("UPLOAD_FAILED");
    expect(error.status).toBe(status);
    expect(error.message).toMatch(message);
    expect(error.message).not.toContain(KEY);
  });

  it("retries 409 submission_in_progress with the same body and reports a replay", async () => {
    let calls = 0;
    const receipt = { submissionId: payload.submissionId, received: 0, new: 0, fixed: 0, reopened: 0 };
    const fake = await platform(() =>
      ++calls === 1
        ? { status: 409, body: { error: { code: "submission_in_progress", message: "Busy." } }, headers: { "Retry-After": "0" } }
        : { status: 201, body: receipt, headers: { "Idempotent-Replayed": "true" } },
    );

    const result = await new IngestClient({ url: fake.url, apiKey: KEY }).send(payload);

    expect(result.replayed).toBe(true);
    expect(fake.requests).toHaveLength(2);
    expect(fake.requests[1]!.body).toBe(fake.requests[0]!.body);
  });

  it("retries a server error and gives up after the last attempt", async () => {
    const fake = await platform(() => ({ status: 503, body: {}, headers: { "Retry-After": "0" } }));
    const client = new IngestClient({ url: fake.url, apiKey: KEY }, { maxAttempts: 2 });
    await expect(client.send(payload)).rejects.toThrow(/HTTP 503/);
    expect(fake.requests).toHaveLength(2);
  });

  it("does not retry 409 submission_id_reused", async () => {
    const fake = await platform(() => ({ status: 409, body: { error: { code: "submission_id_reused", message: "x" } } }));
    await expect(new IngestClient({ url: fake.url, apiKey: KEY }).send(payload)).rejects.toThrow(/different upload/);
    expect(fake.requests).toHaveLength(1);
  });

  it("says when to retry after 429", async () => {
    const fake = await platform(() => ({ status: 429, body: {}, headers: { "Retry-After": "120" } }));
    await expect(new IngestClient({ url: fake.url, apiKey: KEY }).send(payload)).rejects.toThrow(/in 120 seconds/);
  });

  it("never follows a redirect, so the key cannot be sent elsewhere", async () => {
    const fake = await platform(() => ({ status: 307, headers: { Location: "http://127.0.0.1:1/steal" } }));
    await expect(new IngestClient({ url: fake.url, apiKey: KEY }).send(payload)).rejects.toThrow(/redirect \(HTTP 307\)/);
    expect(fake.requests).toHaveLength(1);
  });

  it("reports an unreachable platform", async () => {
    const client = new IngestClient({ url: "http://127.0.0.1:9", apiKey: KEY }, { timeoutMs: 2000, maxWaitMs: 10 });
    await expect(client.send(payload)).rejects.toThrow(/Could not reach the platform|did not answer/);
  });

  it("only allows http:// for this computer", () => {
    expect(IngestClient.endpointFor("http://localhost:3000").href).toBe("http://localhost:3000/api/v1/ingest");
    expect(IngestClient.endpointFor("https://dash.example.com/aegis").href).toBe(
      "https://dash.example.com/aegis/api/v1/ingest",
    );
    expect(() => IngestClient.endpointFor("http://dash.example.com")).toThrow(InvalidInputError);
    expect(() => IngestClient.endpointFor("http://192.168.1.10")).toThrow(InvalidInputError);
    expect(() => IngestClient.endpointFor("https://user:pw@dash.example.com")).toThrow(InvalidInputError);
  });

  it("reads its configuration from the environment", () => {
    expect(IngestClient.configFromEnv({ AEGISCODE_URL: " https://d.example.com ", AEGISCODE_API_KEY: KEY })).toEqual({
      url: "https://d.example.com",
      apiKey: KEY,
    });
    expect(IngestClient.configFromEnv({ AEGISCODE_URL: "https://d.example.com" })).toBeUndefined();
    expect(() => new IngestClient({ url: "https://d.example.com", apiKey: "not-a-key" })).toThrow(InvalidInputError);
  });
});
