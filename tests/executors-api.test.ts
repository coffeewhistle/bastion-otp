import { createServer, type Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { executeSecretHttp } from "../src/vaultd/executors/secret-http.js";
import { mintSingleUseVirtualCard } from "../src/vaultd/executors/virtual-card.js";

describe("virtual_card & secret_http executors", () => {
  let mockServer: Server;
  let baseUrl: string;
  let lastPrivacyBody: Record<string, unknown> | null = null;
  let lastPrivacyAuth: string | undefined;

  beforeAll(async () => {
    mockServer = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const rawBody = Buffer.concat(chunks).toString("utf8");

      if (req.url === "/v1/cards" && req.method === "POST") {
        lastPrivacyAuth = req.headers.authorization;
        lastPrivacyBody = JSON.parse(rawBody) as Record<string, unknown>;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            token: "card_tok_123",
            pan: "4111222233334444",
            cvv: "987",
            exp_month: "08",
            exp_year: "2029",
            last_four: "4444",
            spend_limit: lastPrivacyBody.spend_limit,
            type: "SINGLE_USE",
          }),
        );
        return;
      }

      if (req.url === "/echo-secret") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ authSeen: req.headers.authorization, ok: true }));
        return;
      }

      if (req.url === "/porkbun-mock" && req.method === "POST") {
        const parsed = JSON.parse(rawBody) as Record<string, unknown>;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            status: "SUCCESS",
            echoedApiKey: parsed.apikey,
            echoedSecret: parsed.secretapikey,
            cost: parsed.cost,
            agreeToTerms: parsed.agreeToTerms,
          }),
        );
        return;
      }

      res.writeHead(404).end();
    });

    await new Promise<void>((resolve) => mockServer.listen(0, "127.0.0.1", resolve));
    const addr = mockServer.address();
    if (!addr || typeof addr === "string") throw new Error("no address");
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(() => {
    mockServer.close();
  });

  it("mints a SINGLE_USE Privacy.com card with exact spend limit and safe audit metadata", async () => {
    const out = await mintSingleUseVirtualCard({
      privacyApiKey: "priv_key_test_123",
      apiBaseUrl: baseUrl,
      intentId: "int_abc",
      input: {
        merchantLabel: "DigiKey",
        expectedDomain: "digikey.com",
        maxAmountCents: 3450,
        memo: "ESP32 dev boards",
      },
    });

    expect(lastPrivacyAuth).toBe("api-key priv_key_test_123");
    expect(lastPrivacyBody).toMatchObject({
      type: "SINGLE_USE",
      spend_limit: 3450,
      spend_limit_duration: "FOREVER",
    });
    expect(out.agentResponse.pan).toBe("4111222233334444");
    // Audit metadata MUST NEVER include full PAN or CVV
    expect(JSON.stringify(out.auditRecord)).not.toContain("4111222233334444");
    expect(JSON.stringify(out.auditRecord)).not.toContain("987");
    expect(out.auditRecord.lastFour).toBe("4444");
  });

  it("enforces host allowlist and scrubs secret values echoed in secret_http responses", async () => {
    await expect(
      executeSecretHttp({
        secretValue: "cf_live_token_xyz987",
        allowedHosts: ["api.cloudflare.com"],
        input: {
          secretAlias: "cloudflare",
          method: "POST",
          url: `${baseUrl}/echo-secret`,
        },
      }),
    ).rejects.toThrow(/not in allowedHosts/);

    const host = new URL(baseUrl).host;
    const res = await executeSecretHttp({
      secretValue: "cf_live_token_xyz987",
      allowedHosts: [host],
      input: {
        secretAlias: "cloudflare",
        method: "GET",
        url: `${baseUrl}/echo-secret`,
      },
    });

    expect(res.status).toBe(200);
    expect(res.bodyText).not.toContain("cf_live_token_xyz987");
    expect(res.bodyText).toContain("[REDACTED]");
  });

  it("injects multi-key json_fields secrets (e.g. Porkbun apikey + secretapikey) and scrubs every field from responses", async () => {
    const host = new URL(baseUrl).host;
    const secretJson = JSON.stringify({
      __bastion_secret: "json_fields",
      fields: {
        apikey: "pk1_test_alpha_12345",
        secretapikey: "sk1_test_omega_98765",
      },
    });

    const res = await executeSecretHttp({
      secretValue: secretJson,
      allowedHosts: [host],
      input: {
        secretAlias: "porkbun",
        method: "POST",
        url: `${baseUrl}/porkbun-mock`,
        body: JSON.stringify({ cost: 1108, agreeToTerms: "yes" }),
      },
    });

    expect(res.status).toBe(200);
    expect(res.bodyText).not.toContain("pk1_test_alpha_12345");
    expect(res.bodyText).not.toContain("sk1_test_omega_98765");
    expect(res.bodyText).toContain('"cost":1108');
    expect(res.bodyText).toContain('"agreeToTerms":"yes"');
    expect(res.bodyText).toContain("[REDACTED]");
  });
});
