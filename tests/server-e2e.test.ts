import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { generateTotpCode, generateTotpSecretBase32 } from "../src/vaultd/crypto/totp.js";
import { VaultStore } from "../src/vaultd/db/store.js";
import { parsePolicyConfig } from "../src/vaultd/policy/policy.js";
import { createVaultHttpServer, type RunningVaultServer } from "../src/vaultd/server.js";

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
});
