import * as z from "zod";
import { redactSecrets } from "../../shared/redact.js";

export const SecretHttpInputSchema = z.object({
  secretAlias: z.string().min(1).max(64),
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  url: z.string().url(),
  authHeaderName: z.string().default("Authorization"),
  authScheme: z.string().default("Bearer"),
  headers: z.record(z.string(), z.string()).optional(),
  body: z.string().max(100_000).optional(),
});

export type SecretHttpInput = z.infer<typeof SecretHttpInputSchema>;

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
}): Promise<{ status: number; bodyText: string }> {
  const valid = SecretHttpInputSchema.parse(params.input);
  const parsedUrl = new URL(valid.url);
  if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
    throw new Error(`Unsupported URL protocol '${parsedUrl.protocol}'`);
  }
  const targetHost = parsedUrl.host.toLowerCase();
  const targetHostname = parsedUrl.hostname.toLowerCase();

  const normalizedAllowed = params.allowedHosts.map((h) => h.toLowerCase());
  if (!normalizedAllowed.includes(targetHost) && !normalizedAllowed.includes(targetHostname)) {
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

  const rawText = await res.text();
  return {
    status: res.status,
    bodyText: redactSecrets(rawText, secretsToRedact),
  };
}
