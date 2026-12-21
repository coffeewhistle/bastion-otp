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

  const headerValue = valid.authScheme ? `${valid.authScheme} ${params.secretValue}` : params.secretValue;
  const headers: Record<string, string> = {
    ...(valid.headers ?? {}),
    [valid.authHeaderName]: headerValue,
  };

  const res = await fetch(valid.url, {
    method: valid.method,
    headers,
    body: valid.body,
    redirect: "manual",
    signal: AbortSignal.timeout(20_000),
  });

  const rawText = await res.text();
  return {
    status: res.status,
    bodyText: redactSecrets(rawText, [params.secretValue]),
  };
}
