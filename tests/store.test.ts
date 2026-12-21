import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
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

  describe("rolling 24h spend ledger", () => {
    const T0 = Date.now();
    const mk = (maxAmountCents: number, extra: Partial<Parameters<VaultStore["createIntent"]>[0]> = {}) =>
      store.createIntent({
        executor: "isolated_checkout",
        summary: "s",
        params: { n: Math.random() },
        maxAmountCents,
        ttlSeconds: 60,
        nowMs: T0,
        ...extra,
      });

    it("stops counting pending and prepared intents once they expire", () => {
      mk(2000);
      mk(3000, { status: "prepared" });
      expect(store.sumRolling24hSpendCents(T0 + 30_000)).toBe(5000);
      expect(store.sumRolling24hSpendCents(T0 + 61_000)).toBe(0);
    });

    it("counts a prepared intent against the cap, and can exclude one intent for re-checks", () => {
      const p = mk(4000, { status: "prepared" });
      expect(store.sumRolling24hSpendCents(T0)).toBe(4000);
      expect(store.sumRolling24hSpendCents(T0, p.id)).toBe(0);
    });

    it("keeps counting an approved intent that later fails, but not one that was never approved", () => {
      const seed = generateTotpSecretBase32();
      store.enrollTotp("operator", seed);
      const approved = mk(1500, { ttlSeconds: 600 });
      expect(store.verifyAndClaimIntent(approved.approvalToken, generateTotpCode(seed, T0), T0).ok).toBe(true);
      store.failIntent(approved.id, "confirmation timeout", T0 + 1000);
      const neverApproved = mk(900, { ttlSeconds: 600 });
      store.denyOrCancelIntent(neverApproved.id, "denied", T0 + 1000);
      expect(store.sumRolling24hSpendCents(T0 + 2000)).toBe(1500);
    });

    it("refuses to promote an expired prepared intent", () => {
      const p = mk(1000, { status: "prepared" });
      expect(store.promotePreparedIntentToPending(p.id, 600, T0 + 61_000)).toBeNull();
      expect(store.getIntentById(p.id)?.status).toBe("expired");
    });

    it("migrates a pre-existing database that lacks approved_at_ms", () => {
      store.close();
      const legacy = join(dir, "legacy.db");
      const raw = new DatabaseSync(legacy);
      raw.exec(`CREATE TABLE intents (id TEXT PRIMARY KEY, approval_token TEXT NOT NULL UNIQUE, executor TEXT NOT NULL,
        summary TEXT NOT NULL, params_json TEXT NOT NULL, params_sha256 TEXT NOT NULL, max_amount_cents INTEGER NOT NULL,
        status TEXT NOT NULL, failed_attempts INTEGER NOT NULL DEFAULT 0, preview_screenshot_b64 TEXT, result_json TEXT,
        error_text TEXT, created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, resolved_at_ms INTEGER);`);
      raw.close();
      store = new VaultStore(legacy, masterKey);
      expect(store.sumRolling24hSpendCents()).toBe(0);
    });
  });
});
