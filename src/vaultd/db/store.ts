import { randomBytes, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { canonicalizeJson, sha256Hex } from "../../shared/canonical.js";
import type { ExecutorKind, IntentStatus, SecretMetadata, StoredIntent } from "../../shared/types.js";
import { decryptSecret, encryptSecret } from "../crypto/envelope.js";
import { verifyTotpWithWindow } from "../crypto/totp.js";

const GENESIS_HASH = "0".repeat(64);
const MAX_INTENT_ATTEMPTS = 3;
const GLOBAL_LOCKOUT_STRIKES = 5;
const GLOBAL_LOCKOUT_WINDOW_MS = 5 * 60 * 1000;

export class VaultStore {
  private readonly db: DatabaseSync;
  private readonly masterKey: Buffer;

  constructor(dbPath: string, masterKey: Buffer) {
    if (masterKey.length !== 32) {
      throw new Error("VaultStore requires a 32-byte master key");
    }
    this.masterKey = masterKey;
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS secrets (
        alias TEXT PRIMARY KEY,
        ciphertext TEXT NOT NULL,
        allowed_hosts_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS totp_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        account_name TEXT NOT NULL,
        seed_ciphertext TEXT NOT NULL,
        last_consumed_step INTEGER,
        emergency_locked INTEGER NOT NULL DEFAULT 0,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS totp_failures (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        attempted_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS intents (
        id TEXT PRIMARY KEY,
        approval_token TEXT NOT NULL UNIQUE,
        executor TEXT NOT NULL,
        summary TEXT NOT NULL,
        params_json TEXT NOT NULL,
        params_sha256 TEXT NOT NULL,
        max_amount_cents INTEGER NOT NULL,
        status TEXT NOT NULL,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        preview_screenshot_b64 TEXT,
        result_json TEXT,
        error_text TEXT,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        resolved_at_ms INTEGER
      );

      CREATE TABLE IF NOT EXISTS audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at_ms INTEGER NOT NULL,
        event_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
      );
    `);
    this.migrateColumns();
  }

  /** Adds columns introduced after the first release; idempotent. */
  private migrateColumns(): void {
    const cols = this.db.prepare("PRAGMA table_info(intents)").all() as Array<{ name: string }>;
    if (!cols.some((c) => c.name === "approved_at_ms")) {
      this.db.exec("ALTER TABLE intents ADD COLUMN approved_at_ms INTEGER");
    }
  }

  close(): void {
    this.db.close();
  }

  rawDbForTests(): DatabaseSync {
    return this.db;
  }

  appendAudit(eventType: string, payload: unknown, nowMs = Date.now()): void {
    const payloadJson = canonicalizeJson(payload);
    const last = this.db
      .prepare("SELECT entry_hash FROM audit_events ORDER BY id DESC LIMIT 1")
      .get() as { entry_hash: string } | undefined;
    const prevHash = last?.entry_hash ?? GENESIS_HASH;
    const entryHash = sha256Hex(`${prevHash}|${nowMs}|${eventType}|${payloadJson}`);
    this.db
      .prepare(
        "INSERT INTO audit_events (created_at_ms, event_type, payload_json, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?)",
      )
      .run(nowMs, eventType, payloadJson, prevHash, entryHash);
  }

  verifyAuditChain(): { valid: boolean; count: number; brokenAtId?: number } {
    const rows = this.db
      .prepare("SELECT id, created_at_ms, event_type, payload_json, prev_hash, entry_hash FROM audit_events ORDER BY id ASC")
      .all() as Array<{
      id: number;
      created_at_ms: number;
      event_type: string;
      payload_json: string;
      prev_hash: string;
      entry_hash: string;
    }>;
    let expectedPrev = GENESIS_HASH;
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, count: rows.length, brokenAtId: row.id };
      }
      const computed = sha256Hex(
        `${row.prev_hash}|${row.created_at_ms}|${row.event_type}|${row.payload_json}`,
      );
      if (computed !== row.entry_hash) {
        return { valid: false, count: rows.length, brokenAtId: row.id };
      }
      expectedPrev = row.entry_hash;
    }
    return { valid: true, count: rows.length };
  }

  listRecentAudit(limit = 50): Array<{
    id: number;
    createdAtMs: number;
    eventType: string;
    payloadJson: string;
    entryHash: string;
  }> {
    const rows = this.db
      .prepare("SELECT id, created_at_ms, event_type, payload_json, entry_hash FROM audit_events ORDER BY id DESC LIMIT ?")
      .all(limit) as Array<{
      id: number;
      created_at_ms: number;
      event_type: string;
      payload_json: string;
      entry_hash: string;
    }>;
    return rows.map((r) => ({
      id: r.id,
      createdAtMs: r.created_at_ms,
      eventType: r.event_type,
      payloadJson: r.payload_json,
      entryHash: r.entry_hash,
    }));
  }

  setSecret(alias: string, plaintextValue: string, allowedHosts: string[], nowMs = Date.now()): void {
    const normalizedHosts = allowedHosts.map((h) => h.trim().toLowerCase()).filter(Boolean);
    const ciphertext = encryptSecret(plaintextValue, this.masterKey, `secret:${alias}`);
    this.db
      .prepare(
        `INSERT INTO secrets (alias, ciphertext, allowed_hosts_json, updated_at_ms)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(alias) DO UPDATE SET
           ciphertext = excluded.ciphertext,
           allowed_hosts_json = excluded.allowed_hosts_json,
           updated_at_ms = excluded.updated_at_ms`,
      )
      .run(alias, ciphertext, JSON.stringify(normalizedHosts), nowMs);
    this.appendAudit("secret_upserted", { alias, allowedHosts: normalizedHosts }, nowMs);
  }

  deleteSecret(alias: string, nowMs = Date.now()): boolean {
    const res = this.db.prepare("DELETE FROM secrets WHERE alias = ?").run(alias);
    if (res.changes > 0) {
      this.appendAudit("secret_deleted", { alias }, nowMs);
      return true;
    }
    return false;
  }

  getSecretValue(alias: string): { value: string; allowedHosts: string[] } | null {
    const row = this.db
      .prepare("SELECT ciphertext, allowed_hosts_json FROM secrets WHERE alias = ?")
      .get(alias) as { ciphertext: string; allowed_hosts_json: string } | undefined;
    if (!row) return null;
    return {
      value: decryptSecret(row.ciphertext, this.masterKey, `secret:${alias}`),
      allowedHosts: JSON.parse(row.allowed_hosts_json) as string[],
    };
  }

  listSecretAliases(): SecretMetadata[] {
    const rows = this.db
      .prepare("SELECT alias, allowed_hosts_json, updated_at_ms FROM secrets ORDER BY alias ASC")
      .all() as Array<{ alias: string; allowed_hosts_json: string; updated_at_ms: number }>;
    return rows.map((r) => ({
      alias: r.alias,
      allowedHosts: JSON.parse(r.allowed_hosts_json) as string[],
      updatedAtMs: r.updated_at_ms,
    }));
  }

  enrollTotp(accountName: string, secretBase32: string, nowMs = Date.now()): void {
    const ciphertext = encryptSecret(secretBase32, this.masterKey, `totp:${accountName}`);
    this.db
      .prepare(
        `INSERT INTO totp_config (id, account_name, seed_ciphertext, last_consumed_step, emergency_locked, updated_at_ms)
         VALUES (1, ?, ?, NULL, 0, ?)
         ON CONFLICT(id) DO UPDATE SET
           account_name = excluded.account_name,
           seed_ciphertext = excluded.seed_ciphertext,
           last_consumed_step = NULL,
           emergency_locked = 0,
           updated_at_ms = excluded.updated_at_ms`,
      )
      .run(accountName, ciphertext, nowMs);
    this.appendAudit("totp_enrolled", { accountName }, nowMs);
  }

  setEmergencyLock(locked: boolean, nowMs = Date.now()): void {
    this.db.prepare("UPDATE totp_config SET emergency_locked = ?, updated_at_ms = ? WHERE id = 1").run(
      locked ? 1 : 0,
      nowMs,
    );
    this.appendAudit("emergency_lock_changed", { locked }, nowMs);
  }

  isTotpEnrolled(): boolean {
    const row = this.db.prepare("SELECT id, emergency_locked FROM totp_config WHERE id = 1").get() as
      | { id: number; emergency_locked: number }
      | undefined;
    return Boolean(row && row.emergency_locked === 0);
  }

  verifyStandaloneTotp(code: string, nowMs = Date.now()): { ok: true } | { ok: false; reason: string } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const check = this.verifyAndConsumeTotpInTx(code, nowMs);
      this.db.exec("COMMIT");
      return check;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  private verifyAndConsumeTotpInTx(
    code: string,
    nowMs: number,
  ): { ok: true } | { ok: false; reason: "not_enrolled" | "emergency_locked" | "rate_limited" | "replay" | "invalid_code" } {
    const cfg = this.db
      .prepare("SELECT account_name, seed_ciphertext, last_consumed_step, emergency_locked FROM totp_config WHERE id = 1")
      .get() as
      | {
          account_name: string;
          seed_ciphertext: string;
          last_consumed_step: number | null;
          emergency_locked: number;
        }
      | undefined;

    if (!cfg) return { ok: false, reason: "not_enrolled" };
    if (cfg.emergency_locked !== 0) return { ok: false, reason: "emergency_locked" };

    const recentFailures = this.db
      .prepare("SELECT COUNT(*) as cnt FROM totp_failures WHERE attempted_at_ms >= ?")
      .get(nowMs - GLOBAL_LOCKOUT_WINDOW_MS) as { cnt: number };

    if (recentFailures.cnt >= GLOBAL_LOCKOUT_STRIKES) {
      this.appendAudit("totp_rate_limited", { recentFailures: recentFailures.cnt }, nowMs);
      return { ok: false, reason: "rate_limited" };
    }

    const secretBase32 = decryptSecret(cfg.seed_ciphertext, this.masterKey, `totp:${cfg.account_name}`);
    const verified = verifyTotpWithWindow({
      secretBase32,
      code,
      nowMs,
      lastConsumedStep: cfg.last_consumed_step,
    });

    if (!verified.valid) {
      this.db.prepare("INSERT INTO totp_failures (attempted_at_ms) VALUES (?)").run(nowMs);
      const reason = verified.reason === "replay" ? "replay" : "invalid_code";
      this.appendAudit("totp_failed", { reason }, nowMs);
      return { ok: false, reason };
    }

    this.db
      .prepare("UPDATE totp_config SET last_consumed_step = ?, updated_at_ms = ? WHERE id = 1")
      .run(verified.consumedStep, nowMs);
    this.appendAudit("totp_verified", { step: verified.consumedStep }, nowMs);
    return { ok: true };
  }

  createIntent(input: {
    executor: ExecutorKind;
    summary: string;
    params: unknown;
    maxAmountCents: number;
    ttlSeconds: number;
    status?: "prepared" | "pending";
    previewScreenshotBase64?: string | null;
    nowMs?: number;
  }): StoredIntent {
    const nowMs = input.nowMs ?? Date.now();
    const id = `int_${randomUUID()}`;
    const approvalToken = randomBytes(32).toString("base64url");
    const paramsJson = canonicalizeJson(input.params);
    const paramsSha256 = sha256Hex(paramsJson);
    const status: IntentStatus = input.status ?? "pending";
    const expiresAtMs = nowMs + input.ttlSeconds * 1000;

    this.db
      .prepare(
        `INSERT INTO intents (
          id, approval_token, executor, summary, params_json, params_sha256,
          max_amount_cents, status, failed_attempts, preview_screenshot_b64,
          created_at_ms, expires_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
      )
      .run(
        id,
        approvalToken,
        input.executor,
        input.summary,
        paramsJson,
        paramsSha256,
        input.maxAmountCents,
        status,
        input.previewScreenshotBase64 ?? null,
        nowMs,
        expiresAtMs,
      );

    this.appendAudit(
      "intent_created",
      { id, executor: input.executor, summary: input.summary, maxAmountCents: input.maxAmountCents, paramsSha256, status },
      nowMs,
    );
    return this.getIntentById(id)!;
  }

  promotePreparedIntentToPending(intentId: string, ttlSeconds: number, nowMs = Date.now()): StoredIntent | null {
    const intent = this.getIntentById(intentId);
    if (!intent || intent.status !== "prepared") return null;
    if (nowMs > intent.expiresAtMs) {
      this.db
        .prepare("UPDATE intents SET status = 'expired', resolved_at_ms = ? WHERE id = ? AND status = 'prepared'")
        .run(nowMs, intentId);
      this.appendAudit("intent_expired", { id: intentId }, nowMs);
      return null;
    }
    const expiresAtMs = nowMs + ttlSeconds * 1000;
    this.db
      .prepare("UPDATE intents SET status = 'pending', expires_at_ms = ? WHERE id = ? AND status = 'prepared'")
      .run(expiresAtMs, intentId);
    this.appendAudit("intent_promoted_pending", { id: intentId }, nowMs);
    return this.getIntentById(intentId);
  }

  verifyAndClaimIntent(
    approvalToken: string,
    totpCode: string,
    nowMs = Date.now(),
  ):
    | { ok: true; intent: StoredIntent }
    | {
        ok: false;
        reason:
          | "not_found"
          | "not_pending"
          | "expired"
          | "intent_locked"
          | "not_enrolled"
          | "emergency_locked"
          | "rate_limited"
          | "replay"
          | "invalid_code";
      } {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const intent = this.getIntentByToken(approvalToken);
      if (!intent) {
        this.db.exec("COMMIT");
        return { ok: false, reason: "not_found" };
      }
      if (intent.status === "locked") {
        this.db.exec("COMMIT");
        return { ok: false, reason: "intent_locked" };
      }
      if (intent.status !== "pending") {
        this.db.exec("COMMIT");
        return { ok: false, reason: "not_pending" };
      }
      if (nowMs > intent.expiresAtMs) {
        this.db
          .prepare("UPDATE intents SET status = 'expired', resolved_at_ms = ? WHERE id = ?")
          .run(nowMs, intent.id);
        this.appendAudit("intent_expired", { id: intent.id }, nowMs);
        this.db.exec("COMMIT");
        return { ok: false, reason: "expired" };
      }

      const totpCheck = this.verifyAndConsumeTotpInTx(totpCode, nowMs);
      if (!totpCheck.ok) {
        // Only a genuinely wrong or replayed code is a strike against this intent. Rejections caused
        // by vault state (global lockout, emergency lock, not enrolled) must not burn the operator's
        // intent, or whoever holds an approval URL could lock every intent by tripping the global limit.
        if (totpCheck.reason !== "invalid_code" && totpCheck.reason !== "replay") {
          this.db.exec("COMMIT");
          return { ok: false, reason: totpCheck.reason };
        }
        const attempts = intent.failedAttempts + 1;
        const nextStatus: IntentStatus = attempts >= MAX_INTENT_ATTEMPTS ? "locked" : "pending";
        this.db
          .prepare("UPDATE intents SET failed_attempts = ?, status = ?, resolved_at_ms = ? WHERE id = ?")
          .run(attempts, nextStatus, nextStatus === "locked" ? nowMs : null, intent.id);
        if (nextStatus === "locked") {
          this.appendAudit("intent_locked", { id: intent.id, attempts }, nowMs);
          this.db.exec("COMMIT");
          return { ok: false, reason: "intent_locked" };
        }
        this.db.exec("COMMIT");
        return { ok: false, reason: totpCheck.reason };
      }

      const updated = this.db
        .prepare("UPDATE intents SET status = 'executing', approved_at_ms = ? WHERE id = ? AND status = 'pending'")
        .run(nowMs, intent.id);
      if (updated.changes !== 1) {
        this.db.exec("ROLLBACK");
        return { ok: false, reason: "not_pending" };
      }
      this.appendAudit("intent_approved_executing", { id: intent.id, paramsSha256: intent.paramsSha256 }, nowMs);
      this.db.exec("COMMIT");
      return { ok: true, intent: this.getIntentById(intent.id)! };
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  completeIntent(intentId: string, result: unknown, nowMs = Date.now()): StoredIntent {
    const resultJson = JSON.stringify(result);
    this.db
      .prepare("UPDATE intents SET status = 'completed', result_json = ?, resolved_at_ms = ? WHERE id = ?")
      .run(resultJson, nowMs, intentId);
    this.appendAudit("intent_completed", { id: intentId }, nowMs);
    return this.getIntentById(intentId)!;
  }

  failIntent(intentId: string, errorText: string, nowMs = Date.now()): StoredIntent {
    this.db
      .prepare("UPDATE intents SET status = 'failed', error_text = ?, resolved_at_ms = ? WHERE id = ?")
      .run(errorText, nowMs, intentId);
    this.appendAudit("intent_failed", { id: intentId, errorText }, nowMs);
    return this.getIntentById(intentId)!;
  }

  denyOrCancelIntent(intentId: string, status: "denied" | "cancelled", nowMs = Date.now()): StoredIntent | null {
    const res = this.db
      .prepare("UPDATE intents SET status = ?, resolved_at_ms = ? WHERE id = ? AND status IN ('pending', 'prepared')")
      .run(status, nowMs, intentId);
    if (res.changes === 0) return null;
    this.appendAudit(`intent_${status}`, { id: intentId }, nowMs);
    return this.getIntentById(intentId);
  }

  /**
   * Budget reserved or spent in the last 24h. Conservative by design:
   * - live (unexpired) pending and prepared intents reserve budget, expired ones do not;
   * - executing and completed intents count;
   * - failed intents count only if they were approved (money may have moved before the failure).
   * `excludeIntentId` lets a caller re-check one intent against everything else.
   */
  sumRolling24hSpendCents(nowMs = Date.now(), excludeIntentId?: string): number {
    const sinceMs = nowMs - 24 * 60 * 60 * 1000;
    const row = this.db
      .prepare(
        `SELECT COALESCE(SUM(max_amount_cents), 0) AS total
         FROM intents
         WHERE created_at_ms >= ?
           AND id != ?
           AND (
             status IN ('executing', 'completed')
             OR (status IN ('pending', 'prepared') AND expires_at_ms >= ?)
             OR (status = 'failed' AND approved_at_ms IS NOT NULL)
           )`,
      )
      .get(sinceMs, excludeIntentId ?? "", nowMs) as { total: number };
    return Number(row.total ?? 0);
  }

  /** Intents an operator could still be asked to approve (pending or prepared, unexpired). */
  countOpenIntents(nowMs = Date.now()): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS c FROM intents WHERE status IN ('pending', 'prepared') AND expires_at_ms >= ?")
      .get(nowMs) as { c: number };
    return Number(row.c);
  }

  getIntentById(id: string): StoredIntent | null {
    const row = this.db.prepare("SELECT * FROM intents WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? this.mapIntentRow(row) : null;
  }

  getIntentByToken(token: string): StoredIntent | null {
    const row = this.db
      .prepare("SELECT * FROM intents WHERE approval_token = ?")
      .get(token) as Record<string, unknown> | undefined;
    return row ? this.mapIntentRow(row) : null;
  }

  private mapIntentRow(row: Record<string, unknown>): StoredIntent {
    return {
      id: String(row.id),
      approvalToken: String(row.approval_token),
      executor: row.executor as ExecutorKind,
      summary: String(row.summary),
      paramsJson: String(row.params_json),
      paramsSha256: String(row.params_sha256),
      maxAmountCents: Number(row.max_amount_cents),
      status: row.status as IntentStatus,
      failedAttempts: Number(row.failed_attempts),
      previewScreenshotBase64: (row.preview_screenshot_b64 as string | null) ?? null,
      resultJson: (row.result_json as string | null) ?? null,
      errorText: (row.error_text as string | null) ?? null,
      createdAtMs: Number(row.created_at_ms),
      expiresAtMs: Number(row.expires_at_ms),
      resolvedAtMs: row.resolved_at_ms === null ? null : Number(row.resolved_at_ms),
    };
  }
}
