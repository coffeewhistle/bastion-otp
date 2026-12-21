#!/usr/bin/env node
import { mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { VaultStore } from "./db/store.js";
import { loadPolicyFile } from "./policy/policy.js";
import { createVaultHttpServer } from "./server.js";

function loadMasterKey(): Buffer {
  const credDir = process.env.CREDENTIALS_DIRECTORY;
  const keyPath = credDir
    ? join(credDir, "master_key")
    : (process.env.BASTION_MASTER_KEY_FILE ?? "/etc/bastion-otp/master.key");
  const hexOrRaw = readFileSync(keyPath);
  if (hexOrRaw.length === 32) return hexOrRaw;
  const trimmed = hexOrRaw.toString("utf8").trim();
  const buf = Buffer.from(trimmed, "hex");
  if (buf.length !== 32) {
    throw new Error(`Master key at ${keyPath} must be 32 raw bytes or 64 hex chars`);
  }
  return buf;
}

function loadClientToken(store: VaultStore): string {
  const stored = store.getSecretValue("__mcp_client_token");
  if (!stored) {
    throw new Error("MCP client token not initialized. Run 'bastion-admin init-client-token' first.");
  }
  return stored.value;
}

async function main(): Promise<void> {
  const dataDir = process.env.BASTION_DATA_DIR ?? "/var/lib/bastion-otp";
  const policyPath = process.env.BASTION_POLICY_FILE ?? "/etc/bastion-otp/policy.json";
  const port = Number(process.env.BASTION_PORT ?? "8787");

  mkdirSync(join(dataDir, "browser-profile"), { recursive: true });
  const masterKey = loadMasterKey();
  const policy = loadPolicyFile(policyPath);
  const store = new VaultStore(join(dataDir, "vault.db"), masterKey);
  const clientBearerToken = loadClientToken(store);

  const srv = await createVaultHttpServer({
    store,
    policy,
    clientBearerToken,
    browserProfileDir: join(dataDir, "browser-profile"),
    host: "127.0.0.1",
    port,
  });

  store.appendAudit("vaultd_started", { port: srv.port });
  console.error(`bastion-vaultd listening on ${srv.localBaseUrl}`);
}

main().catch((err) => {
  console.error("FATAL:", err instanceof Error ? err.message : err);
  process.exit(1);
});
