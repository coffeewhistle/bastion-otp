import { readFileSync, statSync } from "node:fs";
import * as z from "zod";
import type { ExecutorKind } from "../../shared/types.js";

export const PolicySchema = z.object({
  publicBaseUrl: z.string().url(),
  maxPerTransactionCents: z.number().int().nonnegative(),
  maxRolling24hCents: z.number().int().nonnegative(),
  intentTtlSeconds: z.number().int().min(60).max(3600).default(600),
  requireTailscaleIdentity: z.boolean().default(true),
  allowedTailscaleUsers: z.array(z.string().min(1)).default([]),
  enabledExecutors: z
    .array(z.enum(["virtual_card", "isolated_checkout", "secret_http"]))
    .default(["virtual_card", "isolated_checkout", "secret_http"]),
  notifyWebhookUrl: z.string().url().optional(),
  /** Optional merchant hostnames (subdomains included) isolated_checkout may visit. Empty = any public host. */
  allowedCheckoutHosts: z.array(z.string().min(1)).default([]),
});

export type PolicyConfig = z.infer<typeof PolicySchema>;

export function parsePolicyConfig(raw: unknown): PolicyConfig {
  return PolicySchema.parse(raw);
}

export function loadPolicyFile(filePath: string): PolicyConfig {
  const content = readFileSync(filePath, "utf8");
  return parsePolicyConfig(JSON.parse(content));
}

export function checkSpendAndIdentityPolicy(params: {
  policy: PolicyConfig;
  executor: ExecutorKind;
  requestedAmountCents: number;
  currentRolling24hCents: number;
  checkApprovalIdentity?: boolean;
  tailscaleUserLogin?: string | undefined;
}): { allowed: true } | { allowed: false; reason: string } {
  if (!params.policy.enabledExecutors.includes(params.executor)) {
    return { allowed: false, reason: `Executor '${params.executor}' is disabled by policy` };
  }
  if (params.requestedAmountCents < 0) {
    return { allowed: false, reason: "Negative amount is invalid" };
  }
  if (params.requestedAmountCents > params.policy.maxPerTransactionCents) {
    return {
      allowed: false,
      reason: `Amount ${params.requestedAmountCents}c exceeds per-transaction cap of ${params.policy.maxPerTransactionCents}c`,
    };
  }
  if (
    params.requestedAmountCents > 0 &&
    params.currentRolling24hCents + params.requestedAmountCents > params.policy.maxRolling24hCents
  ) {
    return {
      allowed: false,
      reason: `Rolling 24h spend (${params.currentRolling24hCents + params.requestedAmountCents}c) would exceed daily cap of ${params.policy.maxRolling24hCents}c`,
    };
  }
  if (params.checkApprovalIdentity && params.policy.requireTailscaleIdentity) {
    const login = params.tailscaleUserLogin?.trim().toLowerCase();
    const allowed = params.policy.allowedTailscaleUsers.map((u) => u.trim().toLowerCase());
    if (!login || !allowed.includes(login)) {
      return {
        allowed: false,
        reason: `Tailscale identity '${params.tailscaleUserLogin ?? "missing"}' is not authorized`,
      };
    }
  }
  return { allowed: true };
}

export interface PolicyCheckResult {
  policy: PolicyConfig;
  warnings: string[];
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]" || h === "::1" || h.endsWith(".localhost");
}

function formatPolicyIssues(err: z.ZodError): string {
  return err.issues
    .map((issue) => `  - ${issue.path.length > 0 ? issue.path.join(".") : "(root)"}: ${issue.message}`)
    .join("\n");
}

/**
 * Validates a policy file the same way vaultd does at boot, and returns warnings for settings
 * that parse but weaken the security model. Throws on unreadable files, invalid JSON, or schema
 * violations. Needs neither master.key nor vault.db.
 */
export function checkPolicyFile(filePath: string): PolicyCheckResult {
  let content: string;
  try {
    content = readFileSync(filePath, "utf8");
  } catch (err) {
    throw new Error(`Cannot read policy file '${filePath}': ${err instanceof Error ? err.message : String(err)}`);
  }

  let raw: unknown;
  try {
    raw = JSON.parse(content);
  } catch (err) {
    throw new Error(`Policy file '${filePath}' is not valid JSON: ${err instanceof Error ? err.message : String(err)}`);
  }

  let policy: PolicyConfig;
  try {
    policy = parsePolicyConfig(raw);
  } catch (err) {
    if (err instanceof z.ZodError) {
      throw new Error(`Policy file '${filePath}' failed schema validation:\n${formatPolicyIssues(err)}`);
    }
    throw err;
  }

  const warnings: string[] = [];
  const baseUrl = new URL(policy.publicBaseUrl);
  const loopback = isLoopbackHostname(baseUrl.hostname);

  if (!policy.requireTailscaleIdentity && !loopback) {
    warnings.push(
      `requireTailscaleIdentity is false but publicBaseUrl ('${baseUrl.origin}') is not localhost: anyone who can reach the approval URL and obtain a token is not identity-checked.`,
    );
  }
  if (policy.requireTailscaleIdentity && policy.allowedTailscaleUsers.length === 0) {
    warnings.push(
      "requireTailscaleIdentity is true but allowedTailscaleUsers is empty: every approval request will be rejected (fail closed).",
    );
  }
  if (baseUrl.protocol !== "https:" && !loopback) {
    warnings.push(
      `publicBaseUrl uses '${baseUrl.protocol}' on a non-localhost host: approval links and one-time codes would travel in cleartext.`,
    );
  }
  if (policy.notifyWebhookUrl) {
    const hook = new URL(policy.notifyWebhookUrl);
    if (hook.protocol !== "https:" && !isLoopbackHostname(hook.hostname)) {
      warnings.push("notifyWebhookUrl is not https: approval links sent to it would travel in cleartext.");
    }
  }
  if (policy.enabledExecutors.length === 0) {
    warnings.push("enabledExecutors is empty: every request will be rejected.");
  }
  if (policy.maxRolling24hCents < policy.maxPerTransactionCents) {
    warnings.push(
      `maxRolling24hCents (${policy.maxRolling24hCents}) is lower than maxPerTransactionCents (${policy.maxPerTransactionCents}): the per-transaction cap can never be fully used.`,
    );
  }

  const knownKeys = new Set(Object.keys(PolicySchema.shape));
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const key of Object.keys(raw as Record<string, unknown>)) {
      if (!knownKeys.has(key)) {
        warnings.push(`Unknown key '${key}' is ignored (typo?).`);
      }
    }
  }

  // POSIX only: the policy must not be editable by the unprivileged service user.
  if (process.platform !== "win32") {
    try {
      const mode = statSync(filePath).mode;
      if ((mode & 0o022) !== 0) {
        warnings.push(
          `Policy file is group/world-writable (mode ${(mode & 0o777).toString(8)}): it should be root-owned and not writable by the 'bastion' service user.`,
        );
      }
    } catch {
      // Stat failures are not actionable here; parsing already succeeded.
    }
  }

  return { policy, warnings };
}
