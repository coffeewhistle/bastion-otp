import { readFileSync } from "node:fs";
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
