import { InvalidInputError, UploadFailedError } from "../errors.js";
import { INGEST_LIMITS, IngestPayloadBuilder, type IngestPayload } from "./IngestPayload.js";

/** Where and with which key to send results; read from AEGISCODE_URL and AEGISCODE_API_KEY. */
export interface IngestConfig {
  url: string;
  apiKey: string;
}

/** The platform's answer to an accepted submission (201). */
export interface IngestReceipt {
  submissionId: string;
  received: number;
  new: number;
  fixed: number;
  reopened: number;
  /** True when the platform already had this submission and answered with the first result. */
  replayed: boolean;
}

export interface IngestClientOptions {
  timeoutMs?: number;
  /** Attempts for network errors, 5xx and 409 submission_in_progress (default 3). */
  maxAttempts?: number;
  /** Longest wait between attempts (default 30 s). */
  maxWaitMs?: number;
  /** Injected in tests. */
  fetch?: typeof fetch;
}

const INGEST_PATH = "api/v1/ingest";

/**
 * SRS: the scanner side of IngestEndpoint (UC-04 step 9). Sends one payload, one way
 * (NFR-08). Every failure becomes an UploadFailedError; the caller keeps the local results
 * (NFR-10). The API key is never put in an error message or a log.
 */
export class IngestClient {
  readonly endpoint: URL;
  private readonly apiKey: string;
  private readonly timeoutMs: number;
  private readonly maxAttempts: number;
  private readonly maxWaitMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(config: IngestConfig, options: IngestClientOptions = {}) {
    this.endpoint = IngestClient.endpointFor(config.url);
    if (!/^aegis_\S+$/.test(config.apiKey)) {
      throw new InvalidInputError("AEGISCODE_API_KEY does not look like an AegisCode project key (aegis_...).");
    }
    this.apiKey = config.apiKey;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxAttempts = options.maxAttempts ?? 3;
    this.maxWaitMs = options.maxWaitMs ?? 30_000;
    this.fetchImpl = options.fetch ?? fetch;
  }

  /** The configuration from the environment, or undefined when it is not set. */
  static configFromEnv(env: Readonly<Record<string, string | undefined>>): IngestConfig | undefined {
    const url = env.AEGISCODE_URL?.trim();
    const apiKey = env.AEGISCODE_API_KEY?.trim();
    return url && apiKey ? { url, apiKey } : undefined;
  }

  /**
   * <platform URL>/api/v1/ingest. Plain http is only allowed to this computer, so the API key
   * never crosses a network unencrypted.
   */
  static endpointFor(platformUrl: string): URL {
    let base: URL;
    try {
      base = new URL(platformUrl);
    } catch {
      throw new InvalidInputError(`AEGISCODE_URL is not a valid URL: ${platformUrl}`);
    }
    if (base.username || base.password || base.search || base.hash) {
      throw new InvalidInputError("AEGISCODE_URL must be the platform address only, without login, query or #.");
    }
    if (base.protocol !== "https:" && !(base.protocol === "http:" && isLoopback(base.hostname))) {
      throw new InvalidInputError("AEGISCODE_URL must use https:// (http:// is only allowed for localhost).");
    }
    if (!base.pathname.endsWith("/")) base.pathname += "/";
    return new URL(INGEST_PATH, base);
  }

  /**
   * Sends the payload. Network errors, 5xx answers and 409 submission_in_progress are retried
   * with the identical body (same submissionId), which the platform stores only once.
   */
  async send(payload: IngestPayload): Promise<IngestReceipt> {
    const body = IngestPayloadBuilder.serialize(payload);
    if (Buffer.byteLength(body) > INGEST_LIMITS.maxBytes) {
      throw new UploadFailedError("The results are larger than the platform's 5 MB limit; nothing was sent.");
    }
    let lastError: UploadFailedError | undefined;
    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      let waitMs = 1000 * 2 ** (attempt - 1);
      try {
        const response = await this.post(body);
        if (response.status === 201) {
          return this.receipt(await response.text(), response.headers.get("idempotent-replayed") === "true");
        }
        const { error, code } = await this.failure(response);
        const retryable = response.status >= 500 || (response.status === 409 && code === "submission_in_progress");
        if (!retryable) throw error;
        lastError = error;
        const retryAfter = Number.parseInt(response.headers.get("retry-after") ?? "", 10);
        if (Number.isFinite(retryAfter)) waitMs = retryAfter * 1000;
      } catch (error) {
        if (error instanceof UploadFailedError && error.status !== undefined) throw error;
        lastError = error instanceof UploadFailedError ? error : this.networkError(error);
      }
      if (attempt < this.maxAttempts) await sleep(Math.min(waitMs, this.maxWaitMs));
    }
    throw lastError!;
  }

  private async post(body: string): Promise<Response> {
    try {
      return await this.fetchImpl(this.endpoint, {
        method: "POST",
        headers: { Authorization: `Bearer ${this.apiKey}`, "Content-Type": "application/json" },
        body,
        // Never follow a redirect: it would send the key to another address.
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (error) {
      throw this.networkError(error);
    }
  }

  private networkError(error: unknown): UploadFailedError {
    const timedOut = error instanceof Error && error.name === "TimeoutError";
    return new UploadFailedError(
      timedOut
        ? `The platform at ${this.endpoint.origin} did not answer within ${Math.round(this.timeoutMs / 1000)}s.`
        : `Could not reach the platform at ${this.endpoint.origin}.`,
      { cause: error },
    );
  }

  private receipt(text: string, replayed: boolean): IngestReceipt {
    try {
      const data = JSON.parse(text) as Partial<IngestReceipt>;
      if (typeof data.submissionId === "string" && typeof data.received === "number") {
        return {
          submissionId: data.submissionId,
          received: data.received,
          new: data.new ?? 0,
          fixed: data.fixed ?? 0,
          reopened: data.reopened ?? 0,
          replayed,
        };
      }
    } catch {
      // fall through
    }
    throw new UploadFailedError("The platform accepted the results but its answer could not be read.", {
      status: 201,
    });
  }

  private async failure(response: Response): Promise<{ error: UploadFailedError; code?: string }> {
    const status = response.status;
    type ErrorBody = { error?: { code?: string; message?: string; details?: unknown } };
    const error = await response
      .json()
      .then((data) => (data as ErrorBody).error)
      .catch(() => undefined);
    const detail = typeof error?.message === "string" ? ` ${error.message.slice(0, 300)}` : "";
    const reason: Record<number, string> = {
      401: "The platform rejected the API key (missing, revoked or unknown). Check AEGISCODE_API_KEY.",
      413: "The results are larger than the platform accepts.",
      415: "The platform did not accept the content type.",
      422: `The platform rejected the results as invalid.${detail}${fieldList(error?.details)}`,
      429: `Too many uploads for this API key.${retryAfter(response.headers.get("retry-after"))}`,
    };
    if (status >= 300 && status < 400) {
      reason[status] = `The platform answered with a redirect (HTTP ${status}); it was not followed, so the API key stayed here. Check AEGISCODE_URL.`;
    }
    if (status === 409) {
      reason[409] =
        error?.code === "submission_id_reused"
          ? "The platform already has a different upload with this submission id. Preview again and send the new payload."
          : "The platform is still storing an earlier attempt of this upload. Try again in a few seconds.";
    }
    const message = reason[status] ?? `The platform answered HTTP ${status}.${detail}`;
    return { error: new UploadFailedError(message, { status }), code: error?.code };
  }
}

function isLoopback(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "");
  return host === "localhost" || host.endsWith(".localhost") || host === "::1" || /^127\.\d+\.\d+\.\d+$/.test(host);
}

function retryAfter(value: string | null): string {
  return value && /^\d+$/.test(value) ? ` Try again in ${value} seconds.` : " Try again later.";
}

/** The field names from a 422 answer, e.g. " Fields: findings.0.cwe". */
function fieldList(details: unknown): string {
  if (!Array.isArray(details)) return "";
  const fields = details
    .map((d) => (typeof d === "string" ? d : typeof d?.field === "string" ? d.field : Array.isArray(d?.loc) ? d.loc.join(".") : ""))
    .filter((f) => f)
    .slice(0, 10);
  return fields.length > 0 ? ` Fields: ${fields.join(", ")}` : "";
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

