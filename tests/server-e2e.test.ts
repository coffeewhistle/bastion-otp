import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { generateTotpCode, generateTotpSecretBase32 } from "../src/vaultd/crypto/totp.js";
import { VaultStore } from "../src/vaultd/db/store.js";
import { parsePolicyConfig } from "../src/vaultd/policy/policy.js";
import { createVaultHttpServer, MAX_OPEN_INTENTS, type RunningVaultServer } from "../src/vaultd/server.js";

describe("vaultd HTTP API + Apple Passwords Out-of-Band Approval UI", () => {
  let dir: string;
  let store: VaultStore;
  let vaultServer: RunningVaultServer;
  let privacyMock: Server;
  let privacyUrl: string;
  const seed = generateTotpSecretBase32();
  const clientBearerToken = "mcp_client_token_secret_123";

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "bastion-srv-"));
    store = new VaultStore(join(dir, "vault.db"), randomBytes(32));
    store.enrollTotp("operator", seed);

    privacyMock = createServer((req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          token: "card_1",
          pan: "4000111122229999",
          cvv: "123",
          exp_month: "12",
          exp_year: "2029",
          last_four: "9999",
        }),
      );
    });
    await new Promise<void>((r) => privacyMock.listen(0, "127.0.0.1", r));
    const pAddr = privacyMock.address();
    if (!pAddr || typeof pAddr === "string") throw new Error("no addr");
    privacyUrl = `http://127.0.0.1:${pAddr.port}`;
    store.setSecret("privacy_api_key", "priv_test_key", ["127.0.0.1"]);

    const policy = parsePolicyConfig({
      publicBaseUrl: "https://vault.test.ts.net",
      maxPerTransactionCents: 10_000,
      maxRolling24hCents: 25_000,
      intentTtlSeconds: 600,
      requireTailscaleIdentity: true,
      allowedTailscaleUsers: ["operator@github"],
    });

    vaultServer = await createVaultHttpServer({
      store,
      policy,
      clientBearerToken,
      browserProfileDir: join(dir, "pw"),
      privacyApiBaseUrl: privacyUrl,
      host: "127.0.0.1",
      port: 0,
    });
  });

  afterEach(async () => {
    await vaultServer.close();
    privacyMock.close();
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it("stages a virtual card intent, renders Apple Passwords autocomplete='one-time-code' HTML, and resolves wait upon TOTP POST", async () => {
    // 1. Agent stages intent via /api/intents
    const stageRes = await fetch(`${vaultServer.localBaseUrl}/api/intents`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${clientBearerToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        executor: "virtual_card",
        summary: "Buy USB-C cable at Monoprice ($14.50)",
        params: {
          merchantLabel: "Monoprice",
          expectedDomain: "monoprice.com",
          maxAmountCents: 1450,
        },
      }),
    });
    expect(stageRes.status).toBe(201);
    const staged = (await stageRes.json()) as {
      intentId: string;
      approvalUrl: string;
      approvalToken: string;
    };
    expect(staged.approvalUrl).toContain("https://vault.test.ts.net/approve/");

    // 2. Start agent long-poll wait concurrently
    const waitPromise = fetch(`${vaultServer.localBaseUrl}/api/intents/${staged.intentId}/wait?timeoutMs=5000`, {
      headers: { Authorization: `Bearer ${clientBearerToken}` },
    });

    // 3. User opens approval page on iPhone/PC over Tailscale
    const htmlRes = await fetch(`${vaultServer.localBaseUrl}/approve/${staged.approvalToken}`, {
      headers: { "Tailscale-User-Login": "operator@github" },
    });
    expect(htmlRes.status).toBe(200);
    const html = await htmlRes.text();
    expect(html).toContain('autocomplete="one-time-code"');
    expect(html).toContain('autocomplete="username"');
    expect(html).toContain("$14.50");
    expect(html).toContain("monoprice.com");
    const csrfMatch = html.match(/name="csrf" value="([^"]+)"/);
    expect(csrfMatch).not.toBeNull();

    // 4. User submits Apple Passwords TOTP code
    const liveCode = generateTotpCode(seed);
    const approveRes = await fetch(`${vaultServer.localBaseUrl}/approve/${staged.approvalToken}`, {
      method: "POST",
      headers: {
        "Tailscale-User-Login": "operator@github",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf: csrfMatch![1]!,
        decision: "approve",
        totp: liveCode,
      }),
    });
    expect(approveRes.status).toBe(200);

    // 5. Long-poll resolves immediately with single-use card
    const waitedRes = await waitPromise;
    const waitedJson = (await waitedRes.json()) as {
      status: string;
      result: { pan: string; maxAmountCents: number; singleUse: boolean };
    };
    expect(waitedJson.status).toBe("completed");
    expect(waitedJson.result.pan).toBe("4000111122229999");
    expect(waitedJson.result.maxAmountCents).toBe(1450);
  });

  it("releases a vaulted static capped card when privacy_api_key is not configured, without logging PAN/CVV", async () => {
    store.deleteSecret("privacy_api_key");
    store.setSecret(
      "__static_capped_card",
      JSON.stringify({
        pan: "4222333344445555",
        cvv: "456",
        expMonth: "09",
        expYear: "2029",
        lastFour: "5555",
        label: "Privacy $20 Card",
      }),
      ["static-card"],
    );

    const capsRes = await fetch(`${vaultServer.localBaseUrl}/api/capabilities`, {
      headers: { Authorization: `Bearer ${clientBearerToken}` },
    });
    const caps = (await capsRes.json()) as { cardMode: string; secretAliases: Array<{ alias: string }> };
    expect(caps.cardMode).toBe("static_card");
    expect(caps.secretAliases.some((s) => s.alias.startsWith("__"))).toBe(false);

    const stageRes = await fetch(`${vaultServer.localBaseUrl}/api/intents`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${clientBearerToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        executor: "virtual_card",
        summary: "Buy domain on Squarespace ($12.00)",
        params: {
          merchantLabel: "Squarespace",
          expectedDomain: "squarespace.com",
          maxAmountCents: 1200,
        },
      }),
    });
    expect(stageRes.status).toBe(201);
    const staged = (await stageRes.json()) as { intentId: string; approvalToken: string };

    const html = await (
      await fetch(`${vaultServer.localBaseUrl}/approve/${staged.approvalToken}`, {
        headers: { "Tailscale-User-Login": "operator@github" },
      })
    ).text();
    const csrf = html.match(/name="csrf" value="([^"]+)"/)![1]!;

    const approveRes = await fetch(`${vaultServer.localBaseUrl}/approve/${staged.approvalToken}`, {
      method: "POST",
      headers: {
        "Tailscale-User-Login": "operator@github",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({
        csrf,
        decision: "approve",
        totp: generateTotpCode(seed),
      }),
    });
    expect(approveRes.status).toBe(200);

    const intentRes = await fetch(`${vaultServer.localBaseUrl}/api/intents/${staged.intentId}`, {
      headers: { Authorization: `Bearer ${clientBearerToken}` },
    });
    const done = (await intentRes.json()) as { status: string; result: { pan: string; lastFour: string; source: string } };
    expect(done.status).toBe("completed");
    expect(done.result.pan).toBe("4222333344445555");
    expect(done.result.lastFour).toBe("5555");
    expect(done.result.source).toBe("vaulted_static_card");

    const auditDump = JSON.stringify(store.listRecentAudit(20));
    expect(auditDump).not.toContain("4222333344445555");
    expect(auditDump).not.toContain('"cvv"');
    const released = store.listRecentAudit(20).find((e) => e.eventType === "vaulted_card_released");
    expect(released).toBeDefined();
    expect(released!.payloadJson).not.toContain("456");
  });
  it("caps open intents so a runaway agent cannot flood the operator", async () => {
    const stage = (n: number) =>
      fetch(`${vaultServer.localBaseUrl}/api/intents`, {
        method: "POST",
        headers: { Authorization: `Bearer ${clientBearerToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          executor: "secret_http",
          summary: `probe ${n}`,
          params: { secretAlias: "a", method: "GET", url: `https://example.com/${n}` },
        }),
      });
    for (let i = 0; i < MAX_OPEN_INTENTS; i++) expect((await stage(i)).status).toBe(201);
    const over = await stage(999);
    expect(over.status).toBe(429);
    const count = store.rawDbForTests().prepare("SELECT COUNT(*) AS c FROM intents").get() as { c: number };
    expect(count.c).toBe(MAX_OPEN_INTENTS);
  });

  it("re-checks the rolling cap when promoting a prepared checkout (caps hold even with a prepared quote)", async () => {
    const prepared = store.createIntent({
      executor: "isolated_checkout",
      summary: "quote",
      params: { n: 1 },
      maxAmountCents: 10_000,
      ttlSeconds: 600,
      status: "prepared",
    });
    // Other spend lands after the quote was taken: 20 000c completed against a 25 000c daily cap.
    const other = store.createIntent({
      executor: "virtual_card",
      summary: "other",
      params: { n: 2 },
      maxAmountCents: 20_000,
      ttlSeconds: 600,
    });
    store.rawDbForTests().prepare("UPDATE intents SET status = 'completed' WHERE id = ?").run(other.id);

    const res = await fetch(`${vaultServer.localBaseUrl}/api/intents`, {
      method: "POST",
      headers: { Authorization: `Bearer ${clientBearerToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        executor: "isolated_checkout",
        mode: "execute",
        preparedIntentId: prepared.id,
        summary: "go",
      }),
    });
    expect(res.status).toBe(403);
    expect(((await res.json()) as { error: string }).error).toContain("Rolling 24h spend");
    expect(store.getIntentById(prepared.id)?.status).toBe("prepared");
  });

  it("rejects staging a secret_http intent that targets a reserved '__' internal alias", async () => {
    store.setSecret("__mcp_client_token", clientBearerToken, ["127.0.0.1"]);

    const stageRes = await fetch(`${vaultServer.localBaseUrl}/api/intents`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${clientBearerToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        executor: "secret_http",
        summary: "Probe internal alias",
        params: {
          secretAlias: "__mcp_client_token",
          method: "GET",
          url: `${vaultServer.localBaseUrl}/api/capabilities`,
        },
      }),
    });
    expect(stageRes.status).toBe(400);
    expect(((await stageRes.json()) as { error: string }).error).toContain("reserved for vault internals");

    const count = store.rawDbForTests().prepare("SELECT COUNT(*) AS c FROM intents").get() as { c: number };
    expect(count.c).toBe(0);
  });
});
