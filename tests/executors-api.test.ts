import { createServer, type Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { executeSecretHttp, SECRET_HTTP_MAX_RESPONSE_BYTES } from "../src/vaultd/executors/secret-http.js";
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

      if (req.url === "/echo-headers") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ headers: req.headers }));
        return;
      }

      if (req.url === "/big") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("A".repeat(SECRET_HTTP_MAX_RESPONSE_BYTES * 2));
        return;
      }

      if (req.url?.startsWith("/echo-then-cut")) {
        // Earlier echoes shrink when redacted; the last copy is cut off by the read limit.
        const secret = "cf_live_token_xyz987_abcdefghijklmnop";
        const pad = Number(new URL(req.url, "http://x").searchParams.get("pad"));
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(`${secret} ${secret} ${secret} ${"B".repeat(pad)}${secret}${"C".repeat(400)}`);
        return;
      }

      if (req.url?.startsWith("/straddle")) {
        // Place the secret so that it crosses the 1 KiB test cap boundary.
        const secret = "cf_live_token_xyz987";
        const cap = 1024;
        const body = "B".repeat(cap - 5) + secret + "C".repeat(cap);
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(body);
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
  it("strips caller-supplied headers that shadow the injected auth header, case-insensitively", async () => {
    const host = new URL(baseUrl).host;
    const res = await executeSecretHttp({
      secretValue: "cf_live_token_xyz987",
      allowedHosts: [host],
      input: {
        secretAlias: "cloudflare",
        method: "GET",
        url: `${baseUrl}/echo-headers`,
        headers: {
          authorization: "Bearer attacker-supplied",
          AUTHORIZATION: "Bearer attacker-supplied-2",
          "X-Trace": "keep-me",
        },
      },
    });

    const seen = (JSON.parse(res.bodyText) as { headers: Record<string, string> }).headers;
    expect(res.bodyText).not.toContain("attacker-supplied");
    expect(seen["x-trace"]).toBe("keep-me");
    // The secret itself is scrubbed from the echoed header, proving the vault's value was the one sent.
    expect(seen["authorization"]).toBe("Bearer [REDACTED]");
  });

  it("strips shadowing of a custom authHeaderName and of structured header secrets", async () => {
    const host = new URL(baseUrl).host;
    const custom = await executeSecretHttp({
      secretValue: "cf_live_token_xyz987",
      allowedHosts: [host],
      input: {
        secretAlias: "svc",
        method: "GET",
        url: `${baseUrl}/echo-headers`,
        authHeaderName: "X-Api-Key",
        authScheme: "",
        headers: { "x-API-key": "attacker-supplied" },
      },
    });
    const customSeen = (JSON.parse(custom.bodyText) as { headers: Record<string, string> }).headers;
    expect(customSeen["x-api-key"]).toBe("[REDACTED]");

    const structured = await executeSecretHttp({
      secretValue: JSON.stringify({
        __bastion_secret: "headers",
        headers: { "X-Auth-Key": "real_header_secret_42" },
      }),
      allowedHosts: [host],
      input: {
        secretAlias: "svc2",
        method: "GET",
        url: `${baseUrl}/echo-headers`,
        headers: { "x-auth-key": "attacker-supplied" },
      },
    });
    const structuredSeen = (JSON.parse(structured.bodyText) as { headers: Record<string, string> }).headers;
    expect(structured.bodyText).not.toContain("attacker-supplied");
    expect(structuredSeen["x-auth-key"]).toBe("[REDACTED]");
  });

  it("marks small responses as not truncated", async () => {
    const host = new URL(baseUrl).host;
    const res = await executeSecretHttp({
      secretValue: "cf_live_token_xyz987",
      allowedHosts: [host],
      input: { secretAlias: "cloudflare", method: "GET", url: `${baseUrl}/echo-secret` },
    });
    expect(res.truncated).toBe(false);
  });

  it("truncates oversized upstream bodies to the response cap and flags truncated: true", async () => {
    const host = new URL(baseUrl).host;
    const res = await executeSecretHttp({
      secretValue: "cf_live_token_xyz987",
      allowedHosts: [host],
      input: { secretAlias: "cloudflare", method: "GET", url: `${baseUrl}/big` },
    });
    expect(res.status).toBe(200);
    expect(res.truncated).toBe(true);
    expect(Buffer.byteLength(res.bodyText, "utf8")).toBe(SECRET_HTTP_MAX_RESPONSE_BYTES);
  });

  it("never leaks a cut-off secret when earlier redactions shrink the text", async () => {
    const secret = "cf_live_token_xyz987_abcdefghijklmnop";
    for (let pad = 0; pad < 200; pad++) {
      const res = await executeSecretHttp({
        secretValue: secret,
        allowedHosts: [new URL(baseUrl).host],
        maxResponseBytes: 200,
        input: { secretAlias: "cloudflare", method: "GET", url: `${baseUrl}/echo-then-cut?pad=${pad}` },
      });
      expect(res.truncated).toBe(true);
      expect(res.bodyText, `pad=${pad}`).not.toContain(secret.slice(0, 4));
    }
  });

  it("never leaks a fragment of a secret that straddles the truncation boundary", async () => {
    const host = new URL(baseUrl).host;
    const secret = "cf_live_token_xyz987";
    const res = await executeSecretHttp({
      secretValue: secret,
      allowedHosts: [host],
      maxResponseBytes: 1024,
      input: { secretAlias: "cloudflare", method: "GET", url: `${baseUrl}/straddle` },
    });
    expect(res.truncated).toBe(true);
    expect(Buffer.byteLength(res.bodyText, "utf8")).toBeLessThanOrEqual(1024);
    // Everything before the secret that survives is upstream padding (or part of the redaction marker).
    expect(res.bodyText).toMatch(/^B+[[\]A-Z]*$/);
    // No prefix of the secret (>= 4 chars) may survive anywhere in the output.
    for (let len = 4; len <= secret.length; len++) {
      expect(res.bodyText).not.toContain(secret.slice(0, len));
    }
  });

  it("refuses reserved '__' aliases so internal secrets can never be used by secret_http", async () => {
    for (const alias of ["__mcp_client_token", "__static_capped_card"]) {
      await expect(
        executeSecretHttp({
          secretValue: "internal-secret-value",
          allowedHosts: [new URL(baseUrl).host],
          input: { secretAlias: alias, method: "GET", url: `${baseUrl}/echo-secret` },
        }),
      ).rejects.toThrow(/reserved for vault internals/);
    }
  });
  it("sends secrets only over https (plain http is allowed to loopback only)", async () => {
    await expect(
      executeSecretHttp({
        secretValue: "cf_live_token_xyz987",
        allowedHosts: ["api.example.com"],
        input: { secretAlias: "svc", method: "GET", url: "http://api.example.com/v1" },
      }),
    ).rejects.toThrow(/only sent over https/);
  });

  it("does not let a port-less allowlist entry authorize a non-default port", async () => {
    await expect(
      executeSecretHttp({
        secretValue: "cf_live_token_xyz987",
        allowedHosts: ["api.example.com"],
        input: { secretAlias: "svc", method: "GET", url: "https://api.example.com:8443/v1" },
      }),
    ).rejects.toThrow(/not in allowedHosts/);
  });

  it("refuses the privacy_api_key alias, which is reserved for the capped virtual_card executor", async () => {
    await expect(
      executeSecretHttp({
        secretValue: "priv_key",
        allowedHosts: ["api.privacy.com"],
        input: { secretAlias: "privacy_api_key", method: "POST", url: "https://api.privacy.com/v1/cards" },
      }),
    ).rejects.toThrow(/reserved for the virtual_card executor/);
  });
});
