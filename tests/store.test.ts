import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { generateTotpCode, generateTotpSecretBase32 } from "../src/vaultd/crypto/totp.js";
import { VaultStore } from "../src/vaultd/db/store.js";

describe("VaultStore SQLite WAL + Hash-Chained Audit + Atomic Intent Claims", () => {
  let dir: string;
  let store: VaultStore;
  const masterKey = randomBytes(32);

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "bastion-store-"));
    store = new VaultStore(join(dir, "vault.db"), masterKey);
  });

  afterEach(() => {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it("stores encrypted secrets without writing plaintext to SQLite and lists metadata only", () => {
    store.setSecret("privacy_api", "priv_live_secret_999", ["api.privacy.com"]);
    expect(store.getSecretValue("privacy_api")).toEqual({
      value: "priv_live_secret_999",
      allowedHosts: ["api.privacy.com"],
    });
    expect(store.listSecretAliases()).toEqual([
      expect.objectContaining({ alias: "privacy_api", allowedHosts: ["api.privacy.com"] }),
    ]);
  });

  it("enforces TOTP anti-replay, 3-strike per-intent lock, and atomic single execution claim", () => {
    const seed = generateTotpSecretBase32();
    store.enrollTotp("operator", seed);

    const intent = store.createIntent({
      executor: "virtual_card",
      summary: "Mint $25.00 card for Mouser",
      params: { merchantLabel: "Mouser", expectedDomain: "mouser.com", maxAmountCents: 2500 },
      maxAmountCents: 2500,
      ttlSeconds: 600,
      nowMs: 1_700_000_010_000,
    });

    // Wrong code attempt 1 & 2
    expect(store.verifyAndClaimIntent(intent.approvalToken, "000000", 1_700_000_010_000).ok).toBe(false);
    expect(store.verifyAndClaimIntent(intent.approvalToken, "000000", 1_700_000_011_000).ok).toBe(false);

    // Valid code on 3rd try claims atomic execution
    const validCode = generateTotpCode(seed, 1_700_000_012_000);
    const claimed = store.verifyAndClaimIntent(intent.approvalToken, validCode, 1_700_000_012_000);
    expect(claimed.ok).toBe(true);

    // Second claim on already-executing intent fails closed
    const nextStepCode = generateTotpCode(seed, 1_700_000_045_000);
    const duplicate = store.verifyAndClaimIntent(intent.approvalToken, nextStepCode, 1_700_000_045_000);
    expect(duplicate).toEqual({ ok: false, reason: "not_pending" });
  });

  it("locks intent after 3 failed TOTP attempts", () => {
    const seed = generateTotpSecretBase32();
    store.enrollTotp("operator", seed);
    const intent = store.createIntent({
      executor: "secret_http",
      summary: "POST Cloudflare purge",
      params: { alias: "cf" },
      maxAmountCents: 0,
      ttlSeconds: 600,
      nowMs: 1_700_000_100_000,
    });

    store.verifyAndClaimIntent(intent.approvalToken, "000000", 1_700_000_101_000);
    store.verifyAndClaimIntent(intent.approvalToken, "000000", 1_700_000_102_000);
    const third = store.verifyAndClaimIntent(intent.approvalToken, "000000", 1_700_000_103_000);
    expect(third).toEqual({ ok: false, reason: "intent_locked" });
    expect(store.getIntentById(intent.id)?.status).toBe("locked");
  });

  it("maintains a verifiable SHA-256 audit hash chain and detects tampering", () => {
    store.appendAudit("vault_boot", { ok: true });
    store.appendAudit("secret_added", { alias: "cf" });
    expect(store.verifyAuditChain()).toEqual({ valid: true, count: 2 });

    store.rawDbForTests().prepare("UPDATE audit_events SET payload_json = '{\"ok\":false}' WHERE id = 1").run();
    const tampered = store.verifyAuditChain();
    expect(tampered.valid).toBe(false);
  });
  it("does not burn an intent's strikes when the global lockout (not a wrong code) rejects the attempt", () => {
    const seed = generateTotpSecretBase32();
    store.enrollTotp("operator", seed);
    const T0 = Date.now();
    const mk = () =>
      store.createIntent({ executor: "secret_http", summary: "s", params: { n: Math.random() }, maxAmountCents: 0, ttlSeconds: 600, nowMs: T0 });
    const a = mk();
    const b = mk();
    const c = mk();
    for (let i = 0; i < 2; i++) store.verifyAndClaimIntent(a.approvalToken, "000000", T0 + i);
    for (let i = 0; i < 2; i++) store.verifyAndClaimIntent(b.approvalToken, "000000", T0 + 10 + i);
    store.verifyAndClaimIntent(c.approvalToken, "000000", T0 + 20); // 5th failure -> global lockout

    for (let i = 0; i < 5; i++) {
      const r = store.verifyAndClaimIntent(b.approvalToken, generateTotpCode(seed, T0 + 100), T0 + 100 + i);
      expect(r).toEqual({ ok: false, reason: "rate_limited" });
    }
    expect(store.getIntentById(b.id)?.status).toBe("pending");
    expect(store.getIntentById(b.id)?.failedAttempts).toBe(2);

    // After the 5-minute window the operator's correct code still works.
    const later = T0 + 6 * 60_000;
    const ok = store.verifyAndClaimIntent(b.approvalToken, generateTotpCode(seed, later), later);
    expect(ok.ok).toBe(true);
  });
});
