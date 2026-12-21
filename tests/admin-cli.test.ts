import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runAdminCommand } from "../src/admin/cli.js";
import { VaultStore } from "../src/vaultd/db/store.js";
import { generateTotpCode, generateTotpSecretBase32 } from "../src/vaultd/crypto/totp.js";

describe("bastion-admin CLI operations", () => {
  let dir: string;
  let keyFile: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "bastion-adm-"));
    keyFile = join(dir, "master.key");
    writeFileSync(keyFile, randomBytes(32).toString("hex"), "utf8");
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("initializes client token, enrolls TOTP with live code confirmation, sets secrets, and verifies audit chain", async () => {
    const tokenOut = await runAdminCommand(["init-client-token"], { dataDir: dir, keyFile });
    expect(tokenOut).toMatch(/BASTION_CLIENT_TOKEN=/);

    const presetSeed = generateTotpSecretBase32();
    const liveCode = generateTotpCode(presetSeed);
    const enrollOut = await runAdminCommand(
      ["enroll", "--account", "operator", "--seed", presetSeed, "--verify-code", liveCode],
      { dataDir: dir, keyFile },
    );
    expect(enrollOut).toContain("otpauth://totp/BastionOTP:operator");
    expect(enrollOut).toContain("TOTP enrollment active");

    await runAdminCommand(["secret-set", "privacy_api_key", "priv_123", "api.privacy.com"], {
      dataDir: dir,
      keyFile,
    });
    const cardOut = await runAdminCommand(
      ["card-set", "4111-2222-3333-4444", "08", "2029", "987", "Privacy $20 Cap"],
      { dataDir: dir, keyFile },
    );
    expect(cardOut).toContain("4444");
    expect(cardOut).not.toContain("4111222233334444");
    expect(cardOut).not.toContain("987");

    const listOut = await runAdminCommand(["secret-list"], { dataDir: dir, keyFile });
    expect(listOut).toContain("privacy_api_key");
    expect(listOut).not.toContain("priv_123");
    expect(listOut).not.toContain("__static_capped_card");

    const auditOut = await runAdminCommand(["audit-verify"], { dataDir: dir, keyFile });
    expect(auditOut).toContain("Audit chain intact");
  });
  it("reads secret and card values from stdin so they never appear in argv", async () => {
    await runAdminCommand(["secret-set", "svc", "-", "api.example.com"], {
      dataDir: dir,
      keyFile,
      readStdin: async () => "tok_from_stdin_123\n",
    });
    const cardOut = await runAdminCommand(["card-set", "-"], {
      dataDir: dir,
      keyFile,
      readStdin: async () => "4111-2222-3333-4444 08 2029 987 Stdin Card\n",
    });
    expect(cardOut).toContain("4444");
    expect(cardOut).not.toContain("987");

    const store = new VaultStore(join(dir, "vault.db"), Buffer.from(readFileSync(keyFile, "utf8").trim(), "hex"));
    try {
      expect(store.getSecretValue("svc")?.value).toBe("tok_from_stdin_123");
      const card = JSON.parse(store.getSecretValue("__static_capped_card")!.value) as Record<string, string>;
      expect(card).toMatchObject({ pan: "4111222233334444", cvv: "987", expYear: "2029", label: "Stdin Card" });
    } finally {
      store.close();
    }
    await expect(
      runAdminCommand(["secret-set", "empty", "-"], { dataDir: dir, keyFile, readStdin: async () => "\n" }),
    ).rejects.toThrow(/Usage/);
  });

  describe("policy-check", () => {
    const validPolicy = {
      publicBaseUrl: "https://bastion.example.ts.net",
      maxPerTransactionCents: 2000,
      maxRolling24hCents: 2000,
      requireTailscaleIdentity: true,
      allowedTailscaleUsers: ["operator@example.com"],
    };

    function writePolicy(body: unknown, name = "policy.json"): string {
      const file = join(dir, name);
      writeFileSync(file, typeof body === "string" ? body : JSON.stringify(body), "utf8");
      chmodSync(file, 0o644);
      return file;
    }

    // Deliberately point data/key at paths that do not exist: policy-check must not touch them.
    const noVault = () => ({ dataDir: join(dir, "no-data"), keyFile: join(dir, "no-master.key") });

    it("accepts a valid policy without master.key or vault.db and reports no warnings", async () => {
      const file = writePolicy(validPolicy);
      const out = await runAdminCommand(["policy-check", file], noVault());
      expect(out).toContain("Policy OK");
      expect(out).toContain("No warnings.");
      expect(existsSync(join(dir, "no-data"))).toBe(false);
    });

    it("falls back to BASTION_POLICY_FILE when no path argument is given", async () => {
      const file = writePolicy(validPolicy);
      const prev = process.env.BASTION_POLICY_FILE;
      process.env.BASTION_POLICY_FILE = file;
      try {
        const out = await runAdminCommand(["policy-check"], noVault());
        expect(out).toContain(file);
      } finally {
        if (prev === undefined) delete process.env.BASTION_POLICY_FILE;
        else process.env.BASTION_POLICY_FILE = prev;
      }
    });

    it("fails on invalid JSON, schema violations, and unreadable files", async () => {
      await expect(runAdminCommand(["policy-check", writePolicy("{ nope")], noVault())).rejects.toThrow(
        /not valid JSON/,
      );
      await expect(
        runAdminCommand(
          ["policy-check", writePolicy({ ...validPolicy, maxPerTransactionCents: -5 }, "bad-schema.json")],
          noVault(),
        ),
      ).rejects.toThrow(/failed schema validation[\s\S]*maxPerTransactionCents/);
      await expect(
        runAdminCommand(["policy-check", writePolicy({ maxRolling24hCents: 1 }, "missing.json")], noVault()),
      ).rejects.toThrow(/publicBaseUrl/);
      await expect(runAdminCommand(["policy-check", join(dir, "absent.json")], noVault())).rejects.toThrow(
        /Cannot read policy file/,
      );
    });

    it("warns when identity checks are off on a non-localhost URL, but not on localhost", async () => {
      const risky = writePolicy(
        { ...validPolicy, requireTailscaleIdentity: false, allowedTailscaleUsers: [] },
        "risky.json",
      );
      const riskyOut = await runAdminCommand(["policy-check", risky], noVault());
      expect(riskyOut).toMatch(/1 warning\(s\)/);
      expect(riskyOut).toContain("requireTailscaleIdentity is false");

      const local = writePolicy(
        {
          ...validPolicy,
          publicBaseUrl: "http://127.0.0.1:8787",
          requireTailscaleIdentity: false,
          allowedTailscaleUsers: [],
        },
        "local.json",
      );
      const localOut = await runAdminCommand(["policy-check", local], noVault());
      expect(localOut).toContain("No warnings.");
    });

    it("warns when identity is required but no users are allowed", async () => {
      const file = writePolicy({ ...validPolicy, allowedTailscaleUsers: [] });
      const out = await runAdminCommand(["policy-check", file], noVault());
      expect(out).toContain("allowedTailscaleUsers is empty");
    });

    it("warns about cleartext URLs, cap inconsistencies, and unknown keys", async () => {
      const file = writePolicy({
        ...validPolicy,
        publicBaseUrl: "http://bastion.example.ts.net",
        notifyWebhookUrl: "http://ntfy.example.com/topic",
        maxRolling24hCents: 100,
        notifyWebhookURL: "typo",
      });
      const out = await runAdminCommand(["policy-check", file], noVault());
      expect(out).toContain("publicBaseUrl uses 'http:'");
      expect(out).toContain("notifyWebhookUrl is not https");
      expect(out).toContain("maxRolling24hCents (100) is lower");
      expect(out).toContain("Unknown key 'notifyWebhookURL'");
    });

    it.skipIf(process.platform === "win32")("warns when the policy file is group/world-writable", async () => {
      const file = writePolicy(validPolicy);
      chmodSync(file, 0o666);
      const out = await runAdminCommand(["policy-check", file], noVault());
      expect(out).toContain("group/world-writable");
    });
  });
});
