import { describe, expect, it } from "vitest";
import { checkSpendAndIdentityPolicy, parsePolicyConfig } from "../src/vaultd/policy/policy.js";

describe("Policy Engine", () => {
  const policy = parsePolicyConfig({
    publicBaseUrl: "https://vault.example.ts.net",
    maxPerTransactionCents: 15_000,
    maxRolling24hCents: 30_000,
    intentTtlSeconds: 600,
    requireTailscaleIdentity: true,
    allowedTailscaleUsers: ["operator@github"],
    enabledExecutors: ["virtual_card", "isolated_checkout", "secret_http"],
  });

  it("rejects transactions above per-transaction or rolling-24h spend ceilings", () => {
    expect(
      checkSpendAndIdentityPolicy({
        policy,
        executor: "virtual_card",
        requestedAmountCents: 20_000,
        currentRolling24hCents: 0,
      }),
    ).toEqual({ allowed: false, reason: "Amount 20000c exceeds per-transaction cap of 15000c" });

    expect(
      checkSpendAndIdentityPolicy({
        policy,
        executor: "virtual_card",
        requestedAmountCents: 10_000,
        currentRolling24hCents: 25_000,
      }),
    ).toEqual({ allowed: false, reason: "Rolling 24h spend (35000c) would exceed daily cap of 30000c" });
  });

  it("enforces Tailscale-User-Login allowlist on approval actions", () => {
    expect(
      checkSpendAndIdentityPolicy({
        policy,
        executor: "secret_http",
        requestedAmountCents: 0,
        currentRolling24hCents: 0,
        checkApprovalIdentity: true,
        tailscaleUserLogin: "attacker@github",
      }),
    ).toEqual({ allowed: false, reason: "Tailscale identity 'attacker@github' is not authorized" });

    expect(
      checkSpendAndIdentityPolicy({
        policy,
        executor: "secret_http",
        requestedAmountCents: 0,
        currentRolling24hCents: 0,
        checkApprovalIdentity: true,
        tailscaleUserLogin: "operator@github",
      }),
    ).toEqual({ allowed: true });
  });
});
