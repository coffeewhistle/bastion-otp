import * as z from "zod";
import { redactSecrets } from "../../shared/redact.js";

export const SecretHttpInputSchema = z.object({
  secretAlias: z
    .string()
    .min(1)
    .max(64)
    // "__"-prefixed aliases hold vault internals (MCP client token, vaulted card). They are hidden
    // from capabilities, but an agent can guess them, so they must never be usable as API secrets.
    .refine((alias) => !alias.startsWith("__"), "Secret aliases starting with '__' are reserved for vault internals")
    // The Privacy.com key is for the virtual_card executor only, whose spend limit is policy-capped.
    // Through secret_http it could mint cards of any size and read their PANs back.
    .refine((alias) => alias !== "privacy_api_key", "'privacy_api_key' is reserved for the virtual_card executor"),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  url: z.string().url(),
  authHeaderName: z.string().default("Authorization"),
  authScheme: z.string().default("Bearer"),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.string().max(100_000).optional(),
});

export type SecretHttpInput = z.infer<typeof SecretHttpInputSchema>;

/** Upstream response bodies larger than this are truncated (after secret redaction). */
export const SECRET_HTTP_MAX_RESPONSE_BYTES = 512 * 1024;

export interface SecretHttpResult {
  status: number;
  bodyText: string;
  /** True when the upstream body exceeded the response cap and was cut short. */
  truncated: boolean;
}

/** Longest form a secret can take after the redaction variants (raw, URL-encoded, Base64). */
function longestRedactionVariantBytes(secrets: readonly string[]): number {
  let longest = 0;
  for (const raw of secrets) {
    if (!raw) continue;
    const variants = [raw, encodeURIComponent(raw), Buffer.from(raw, "utf8").toString("base64")];
    for (const v of variants) longest = Math.max(longest, Buffer.byteLength(v, "utf8"));
  }
  return longest;
}

/**
 * Reads at most `limitBytes` of the body and cancels the rest of the stream, so a hostile or
 * misconfigured upstream cannot make the vault buffer an unbounded response.
 */
async function readBodyCapped(res: Response, limitBytes: number): Promise<{ bytes: Buffer; overflow: boolean }> {
  if (!res.body) return { bytes: Buffer.alloc(0), overflow: false };
  const reader = res.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  let overflow = false;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value);
      if (total + chunk.length > limitBytes) {
        chunks.push(chunk.subarray(0, limitBytes - total));
        total = limitBytes;
        overflow = true;
        break;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    if (overflow) await reader.cancel().catch(() => undefined);
  }
  return { bytes: Buffer.concat(chunks), overflow };
}

type StructuredSecret =
  | { kind: "json_fields"; fields: Record<string, string> }
  | { kind: "headers"; headers: Record<string, string> };

function parseStructuredSecret(raw: string): StructuredSecret | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{")) return null;
  try {
    const obj = JSON.parse(trimmed) as Record<string, unknown>;
    if (obj.__bastion_secret === "json_fields" && obj.fields && typeof obj.fields === "object" && !Array.isArray(obj.fields)) {
      const fields: Record<string, string> = {};
      for (const [k, v] of Object.entries(obj.fields as Record<string, unknown>)) {
        if (typeof v === "string") fields[k] = v;
      }
      if (Object.keys(fields).length > 0) return { kind: "json_fields", fields };
    }
    if (obj.__bastion_secret === "headers" && obj.headers && typeof obj.headers === "object" && !Array.isArray(obj.headers)) {
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(obj.headers as Record<string, unknown>)) {
        if (typeof v === "string") headers[k] = v;
      }
      if (Object.keys(headers).length > 0) return { kind: "headers", headers };
    }
  } catch {
    return null;
  }
  return null;
}

function stripHeaderCaseInsensitive(headers: Record<string, string>, nameToStrip: string): void {
  const target = nameToStrip.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      delete headers[key];
    }
  }
}

export async function executeSecretHttp(params: {
  secretValue: string;
  allowedHosts: string[];
  input: Omit<SecretHttpInput, "authHeaderName" | "authScheme"> & {
    authHeaderName?: string;
    authScheme?: string;
  };
  /** Test hook; production callers use SECRET_HTTP_MAX_RESPONSE_BYTES. */
  maxResponseBytes?: number;
}): Promise<SecretHttpResult> {
  const valid = SecretHttpInputSchema.parse(params.input);
  const parsedUrl = new URL(valid.url);
  const targetHost = parsedUrl.host.toLowerCase(); // includes the port when it is not the scheme default
  const targetHostname = parsedUrl.hostname.toLowerCase();
  const loopback = targetHostname === "localhost" || targetHostname === "127.0.0.1" || targetHostname === "[::1]";
  if (parsedUrl.protocol !== "https:" && !(parsedUrl.protocol === "http:" && loopback)) {
    throw new Error(
      `Unsupported URL protocol '${parsedUrl.protocol}': secrets are only sent over https (plain http only to loopback)`,
    );
  }

  // An allowlist entry without a port matches only the scheme-default port, so 'api.example.com'
  // does not also authorize 'api.example.com:8443'. Entries may include an explicit ':port'.
  const normalizedAllowed = params.allowedHosts.map((h) => h.toLowerCase());
  if (!normalizedAllowed.includes(targetHost)) {
    throw new Error(`Target host '${targetHost}' is not in allowedHosts for secret '${valid.secretAlias}'`);
  }

  const headers: Record<string, string> = { ...(valid.headers ?? {}) };
  let body = valid.body;
  const secretsToRedact: string[] = [params.secretValue];

  const structured = parseStructuredSecret(params.secretValue);
  if (structured?.kind === "json_fields") {
    let bodyObj: Record<string, unknown> = {};
    if (body && body.trim().length > 0) {
      const parsedBody = JSON.parse(body) as unknown;
      if (!parsedBody || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
        throw new Error(`Secret '${valid.secretAlias}' requires a JSON object request body`);
      }
      bodyObj = parsedBody as Record<string, unknown>;
    }
    for (const [k, v] of Object.entries(structured.fields)) {
      bodyObj[k] = v;
      secretsToRedact.push(v);
    }
    body = JSON.stringify(bodyObj);
    const hasContentType = Object.keys(headers).some((k) => k.toLowerCase() === "content-type");
    if (!hasContentType) {
      headers["Content-Type"] = "application/json";
    }
  } else if (structured?.kind === "headers") {
    for (const [k, v] of Object.entries(structured.headers)) {
      stripHeaderCaseInsensitive(headers, k);
      headers[k] = v;
      secretsToRedact.push(v);
    }
  } else {
    const headerValue = valid.authScheme ? `${valid.authScheme} ${params.secretValue}` : params.secretValue;
    stripHeaderCaseInsensitive(headers, valid.authHeaderName);
    headers[valid.authHeaderName] = headerValue;
  }

  const res = await fetch(valid.url, {
    method: valid.method,
    headers,
    body,
    redirect: "manual",
    signal: AbortSignal.timeout(20_000),
  });

  // Read a little past the cap so a secret straddling the cut point is still fully visible to the
  // redactor; the redacted text is then truncated, never the raw text. When the read itself was cut
  // short, its last bytes may hold an incomplete secret the redactor cannot recognize, and earlier
  // redactions shrink the text enough to pull that fragment back under the cap. So the final `margin`
  // bytes are always dropped (+4 covers a multi-byte character split by the cut).
  const cap = params.maxResponseBytes ?? SECRET_HTTP_MAX_RESPONSE_BYTES;
  const margin = longestRedactionVariantBytes(secretsToRedact) + 4;
  const { bytes, overflow } = await readBodyCapped(res, cap + margin);
  const redactedBytes = Buffer.from(redactSecrets(bytes.toString("utf8"), secretsToRedact), "utf8");
  const safeLength = overflow ? Math.max(0, redactedBytes.length - margin) : redactedBytes.length;
  const keep = Math.min(cap, safeLength);
  const truncated = overflow || keep < redactedBytes.length;
  const bodyText = redactedBytes.subarray(0, keep).toString("utf8");
  return { status: res.status, bodyText, truncated };
}
