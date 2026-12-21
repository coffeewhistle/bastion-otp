import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { generateTotpCode, generateTotpSecretBase32 } from "../src/vaultd/crypto/totp.js";
import { VaultStore } from "../src/vaultd/db/store.js";
import { parsePolicyConfig } from "../src/vaultd/policy/policy.js";
import { createVaultHttpServer } from "../src/vaultd/server.js";
import { VaultBridgeClient } from "../src/mcp/client.js";
import { createBastionMcpServer } from "../src/mcp/server.js";

describe("bastion-mcp Disposable Sidecar & Live Bridge", () => {
  it("creates MCP server in <50ms offline and gracefully fast-fails when Proxmox LXC is nuked/stopped", async () => {
    const t0 = performance.now();
    const deadClient = new VaultBridgeClient({
      vaultBaseUrl: "http://127.0.0.1:1", // Closed port simulating nuked LXC
      clientBearerToken: "unused",
      connectTimeoutMs: 500,
    });
    const mcp = createBastionMcpServer(deadClient);
    expect(mcp).toBeDefined();
    expect(performance.now() - t0).toBeLessThan(50);

    const status = await deadClient.getCapabilitiesSafe();
    expect(status.online).toBe(false);
    if (!status.online) {
      expect(status.message).toContain("offline or disabled");
    }
  });

  it("bridges a staged intent, fires desktop browser auto-open, and resolves after out-of-band TOTP approval", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bastion-mcp-"));
    const store = new VaultStore(join(dir, "vault.db"), randomBytes(32));
    const seed = generateTotpSecretBase32();
    store.enrollTotp("operator", seed);
    store.setSecret("demo_api", "super_secret_token", ["example.com"]);

    const vault = await createVaultHttpServer({
      store,
      policy: parsePolicyConfig({
        publicBaseUrl: "https://vault.home.ts.net",
        maxPerTransactionCents: 5000,
        maxRolling24hCents: 10000,
        requireTailscaleIdentity: false,
      }),
      clientBearerToken: "tok_live",
      browserProfileDir: join(dir, "pw"),
      port: 0,
    });

    try {
      const openedUrls: string[] = [];
      const bridge = new VaultBridgeClient({
        vaultBaseUrl: vault.localBaseUrl,
        clientBearerToken: "tok_live",
        waitTimeoutMs: 4000,
        onApprovalUrl: (u) => {
          openedUrls.push(u);
          // Simulate user tapping Face ID + Approve out-of-band 100ms later
          setTimeout(async () => {
            const token = u.split("/approve/")[1]!;
            const page = await (await fetch(`${vault.localBaseUrl}/approve/${token}`)).text();
            const csrf = page.match(/name="csrf" value="([^"]+)"/)![1]!;
            await fetch(`${vault.localBaseUrl}/approve/${token}`, {
              method: "POST",
              headers: { "Content-Type": "application/x-www-form-urlencoded" },
              body: new URLSearchParams({
                csrf,
                decision: "approve",
                totp: generateTotpCode(seed),
              }),
            });
          }, 80);
        },
      });

      const caps = await bridge.getCapabilitiesSafe();
      expect(caps.online).toBe(true);

      // Stage an intent that gets denied or approved out-of-band (test cancel/approve cycle)
      const staged = await bridge.stageAndWait({
        executor: "secret_http",
        summary: "Test gated call",
        params: {
          secretAlias: "demo_api",
          method: "GET",
          url: "https://unallowed.invalid/test", // Will execute after TOTP and fail-closed on host allowlist!
        },
      });

      expect(openedUrls).toHaveLength(1);
      expect(openedUrls[0]).toContain("https://vault.home.ts.net/approve/");
      expect(staged.online).toBe(true);
      if (staged.online) {
        expect(staged.intent.status).toBe("failed");
        expect(staged.intent.error).toContain("not in allowedHosts");
      }
    } finally {
      await vault.close();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
