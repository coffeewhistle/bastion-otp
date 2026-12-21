#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/server/stdio";
import { openUrlInDesktopBrowser, VaultBridgeClient } from "./client.js";
import { createBastionMcpServer } from "./server.js";

async function main(): Promise<void> {
  const autoOpen = (process.env.BASTION_AUTO_OPEN ?? "true").toLowerCase() !== "false";
  const rawWaitMs = process.env.BASTION_WAIT_TIMEOUT_MS;
  const parsedWaitMs = rawWaitMs !== undefined ? Number.parseInt(rawWaitMs, 10) : Number.NaN;
  const waitTimeoutMs = Number.isFinite(parsedWaitMs) && parsedWaitMs >= 0 ? parsedWaitMs : undefined;
  const client = new VaultBridgeClient({
    vaultBaseUrl: process.env.BASTION_VAULT_URL ?? "",
    clientBearerToken: process.env.BASTION_CLIENT_TOKEN ?? "",
    waitTimeoutMs,
    onApprovalUrl: autoOpen ? openUrlInDesktopBrowser : undefined,
  });

  const server = createBastionMcpServer(client);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("bastion-mcp fatal:", err);
  process.exit(1);
});
