#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, realpathSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import QRCode from "qrcode";
import {
  buildApplePasswordsOtpAuthUri,
  generateTotpSecretBase32,
  verifyTotpWithWindow,
} from "../vaultd/crypto/totp.js";
import { VaultStore } from "../vaultd/db/store.js";
import { checkPolicyFile } from "../vaultd/policy/policy.js";

async function defaultReadStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

export async function runAdminCommand(
  args: string[],
  envOpts?: { dataDir?: string; keyFile?: string; readStdin?: () => Promise<string> },
): Promise<string> {
  const [cmd, ...rest] = args;
  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    return "Usage: bastion-admin <init-client-token | enroll | card-set | card-delete | secret-set | secret-list | secret-delete | emergency-lock [on|off] | audit-verify | policy-check [path]>";
  }

  // Runs before any key/database access: policy-check needs neither master.key nor vault.db.
  if (cmd === "policy-check") {
    const policyPath = rest[0] ?? process.env.BASTION_POLICY_FILE ?? "/etc/bastion-otp/policy.json";
    const { warnings } = checkPolicyFile(policyPath);
    const header = `Policy OK: ${policyPath}`;
    if (warnings.length === 0) return `${header}\nNo warnings.`;
    return `${header}\n${warnings.length} warning(s):\n${warnings.map((w) => `  ! ${w}`).join("\n")}`;
  }

  const dataDir = envOpts?.dataDir ?? process.env.BASTION_DATA_DIR ?? "/var/lib/bastion-otp";
  const keyFile = envOpts?.keyFile ?? process.env.BASTION_MASTER_KEY_FILE ?? "/etc/bastion-otp/master.key";
  mkdirSync(dataDir, { recursive: true });
  const keyBytes = readFileSync(keyFile);
  const masterKey = keyBytes.length === 32 ? keyBytes : Buffer.from(keyBytes.toString("utf8").trim(), "hex");
  if (masterKey.length !== 32) {
    throw new Error(`Master key at ${keyFile} must be 32 raw bytes or 64 hex characters`);
  }
  const store = new VaultStore(join(dataDir, "vault.db"), masterKey);

  try {

    if (cmd === "init-client-token") {
      const token = `bastion_${randomBytes(32).toString("base64url")}`;
      store.setSecret("__mcp_client_token", token, ["localhost"]);
      return `MCP Client Bearer Token generated (save on your workstation):\nBASTION_CLIENT_TOKEN=${token}`;
    }

    if (cmd === "enroll") {
      const accountIdx = rest.indexOf("--account");
      const accountName = accountIdx >= 0 ? rest[accountIdx + 1]! : (process.env.BASTION_ACCOUNT_NAME ?? "admin");
      const seedIdx = rest.indexOf("--seed");
      const secretBase32 = seedIdx >= 0 ? rest[seedIdx + 1]! : generateTotpSecretBase32();
      const verifyIdx = rest.indexOf("--verify-code");

      const uri = buildApplePasswordsOtpAuthUri({
        accountName,
        issuer: "BastionOTP",
        secretBase32,
      });
      const qrAscii = await QRCode.toString(uri, { type: "terminal", small: true });

      let codeToVerify = verifyIdx >= 0 ? rest[verifyIdx + 1]! : "";
      if (!codeToVerify) {
        process.stdout.write(
          `\nScan this QR code with your authenticator app (Apple Passwords, 1Password, Bitwarden, Google Authenticator, Authy):\n\n${qrAscii}\nURI: ${uri}\nSetup Key: ${secretBase32}\n\n`,
        );
        const rl = createInterface({ input: process.stdin, output: process.stdout });
        codeToVerify = await rl.question("Enter 6-digit code from your authenticator app to activate: ");
        rl.close();
      }

      const check = verifyTotpWithWindow({
        secretBase32,
        code: codeToVerify,
        lastConsumedStep: null,
      });
      if (!check.valid) {
        throw new Error(`Verification failed (${check.reason}). Enrollment NOT saved.`);
      }
      store.enrollTotp(accountName, secretBase32);
      return `${qrAscii}\n${uri}\nTOTP enrollment active for '${accountName}'.`;
    }

    if (cmd === "card-set") {
      // Pass '-' as the only argument to read "<pan> <MM> <YYYY> <cvv> [label]" from stdin, keeping the
      // card out of argv (ps output, shell history, `pct exec` logs).
      const cardArgs =
        rest.length === 1 && rest[0] === "-"
          ? ((await (envOpts?.readStdin ?? defaultReadStdin)()).trim().split(/\s+/).filter(Boolean))
          : rest;
      const [rawPan, expMonth, expYear, cvv, ...labelParts] = cardArgs;
      const pan = (rawPan ?? "").replace(/[\s-]/g, "");
      if (!/^\d{13,19}$/.test(pan) || !/^\d{2}$/.test(expMonth ?? "") || !/^\d{2,4}$/.test(expYear ?? "") || !/^\d{3,4}$/.test(cvv ?? "")) {
        throw new Error("Usage: bastion-admin card-set <pan> <MM> <YYYY> <cvv> [label]   (or: card-set -  to read the same fields from stdin)");
      }
      const normalizedYear = expYear!.length === 2 ? `20${expYear}` : expYear!;
      const label = labelParts.join(" ").trim() || "Vaulted Capped Card";
      const lastFour = pan.slice(-4);
      store.setSecret(
        "__static_capped_card",
        JSON.stringify({ pan, expMonth, expYear: normalizedYear, cvv, lastFour, label }),
        ["static-card"],
      );
      return `Saved encrypted capped card ending in ${lastFour} (${label}).`;
    }

    if (cmd === "card-delete") {
      return store.deleteSecret("__static_capped_card")
        ? "Deleted vaulted capped card."
        : "No vaulted capped card stored.";
    }

    if (cmd === "secret-set") {
      const [alias, rawValue, hostsCsv] = rest;
      // Value '-' reads the secret from stdin (one trailing newline stripped) so it stays out of argv.
      const value =
        rawValue === "-" ? (await (envOpts?.readStdin ?? defaultReadStdin)()).replace(/\r?\n$/, "") : rawValue;
      if (!alias || !value) {
        throw new Error(
          "Usage: bastion-admin secret-set <alias> <value|-> [comma-separated-allowed-hosts]   ('-' reads the value from stdin)",
        );
      }
      const hosts = (hostsCsv ?? "").split(",").map((s) => s.trim()).filter(Boolean);
      store.setSecret(alias, value, hosts);
      return `Saved secret '${alias}' (allowedHosts: ${hosts.join(", ") || "none"})`;
    }

    if (cmd === "secret-list") {
      const items = store.listSecretAliases().filter((s) => !s.alias.startsWith("__"));
      return items.length === 0
        ? "No user secrets stored."
        : items.map((i) => `${i.alias} -> [${i.allowedHosts.join(", ")}]`).join("\n");
    }

    if (cmd === "secret-delete") {
      const [alias] = rest;
      if (!alias) throw new Error("Usage: bastion-admin secret-delete <alias>");
      return store.deleteSecret(alias) ? `Deleted '${alias}'.` : `Secret '${alias}' not found.`;
    }

    if (cmd === "emergency-lock") {
      const lock = rest[0] !== "off";
      store.setEmergencyLock(lock);
      return `Emergency lock is now ${lock ? "ENABLED (all approvals blocked)" : "DISABLED"}.`;
    }

    if (cmd === "audit-verify") {
      const result = store.verifyAuditChain();
      if (!result.valid) {
        throw new Error(`TAMPER DETECTED at audit event #${result.brokenAtId}`);
      }
      return `Audit chain intact (${result.count} events verified).`;
    }

    throw new Error(
      "Commands: init-client-token | enroll | card-set | card-delete | secret-set | secret-list | secret-delete | emergency-lock [on|off] | audit-verify | policy-check [path]",
    );
  } finally {
    store.close();
  }
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url;
  } catch {
    return false;
  }
})();

if (isMain) {
  runAdminCommand(process.argv.slice(2))
    .then((out) => console.log(out))
    .catch((err) => {
      console.error("ERROR:", err instanceof Error ? err.message : err);
      process.exit(1);
    });
}
