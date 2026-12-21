import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod";
import type { VaultBridgeClient } from "./client.js";

function formatResult(data: unknown, isError = false) {
  return {
    content: [{ type: "text" as const, text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }],
    ...(isError ? { isError: true } : {}),
  };
}

function isTerminalFailureStatus(status: string): boolean {
  return status === "failed" || status === "denied" || status === "expired" || status === "cancelled";
}

export function createBastionMcpServer(client: VaultBridgeClient): McpServer {
  const server = new McpServer({ name: "bastion-otp", version: "0.1.0" });

  server.registerTool(
    "vault_list_capabilities",
    {
      description:
        "Check if BastionOTP is online and list enabled TOTP-gated executors, spend ceilings, and available secret aliases (never values). Safe to call even if vault is offline.",
      inputSchema: z.object({}),
    },
    async () => {
      const res = await client.getCapabilitiesSafe();
      if (!res.online) return formatResult(res.message, true);
      return formatResult(res.capabilities);
    },
  );

  server.registerTool(
    "vault_request_virtual_card",
    {
      description:
        "Request a SINGLE-USE virtual payment card hard-capped at maxAmountCents. Triggers an out-of-band Apple Passwords TOTP approval prompt on the user's PC/iPhone.",
      inputSchema: z.object({
        summary: z.string().min(1).max(160).describe("Clear human-readable summary shown on approval screen"),
        merchantLabel: z.string().min(1).max(80),
        expectedDomain: z.string().min(3).max(120),
        maxAmountCents: z.number().int().positive().describe("Exact maximum charge in integer USD cents"),
        memo: z.string().max(120).optional(),
        wait: z
          .boolean()
          .default(true)
          .describe(
            "Wait briefly for approval before returning. Set false to return approvalUrl immediately (e.g. for mobile/chat approval), then poll with vault_check_intent.",
          ),
      }),
    },
    async ({ summary, wait, ...params }) => {
      try {
        const out = await client.stageAndWait({ executor: "virtual_card", summary, params }, { wait });
        if (!out.online) return formatResult(out.message, true);
        return formatResult(out.intent, isTerminalFailureStatus(out.intent.status));
      } catch (err) {
        return formatResult(err instanceof Error ? err.message : String(err), true);
      }
    },
  );

  server.registerTool(
    "vault_prepare_checkout",
    {
      description:
        "Phase 1 of isolated checkout (no order placed): opens checkoutUrl in the Proxmox vault's isolated browser, verifies the live total, and captures a screenshot for TOTP review.",
      inputSchema: z.object({
        summary: z.string().min(1).max(160),
        checkoutUrl: z.string().url(),
        totalSelector: z.string().min(1),
        submitSelector: z.string().min(1),
        maxExpectedCents: z.number().int().positive(),
        confirmationSelector: z.string().min(1).optional(),
      }),
    },
    async ({ summary, ...params }) => {
      try {
        const out = await client.stageOnly({
          executor: "isolated_checkout",
          mode: "prepare",
          summary,
          params,
        });
        if (!out.online) return formatResult(out.message, true);
        return formatResult(out.intent);
      } catch (err) {
        return formatResult(err instanceof Error ? err.message : String(err), true);
      }
    },
  );

  server.registerTool(
    "vault_execute_checkout",
    {
      description:
        "Phase 2 of isolated checkout: displays the Phase 1 screenshot + total for Apple Passwords TOTP approval, re-verifies zero price increase, and clicks Place Order.",
      inputSchema: z.object({
        preparedIntentId: z.string().min(1),
        summary: z.string().min(1).max(160),
        wait: z
          .boolean()
          .default(true)
          .describe(
            "Wait briefly for approval before returning. Set false to return approvalUrl immediately (e.g. for mobile/chat approval), then poll with vault_check_intent.",
          ),
      }),
    },
    async ({ preparedIntentId, summary, wait }) => {
      try {
        const out = await client.stageAndWait(
          {
            executor: "isolated_checkout",
            mode: "execute",
            preparedIntentId,
            summary,
          },
          { wait },
        );
        if (!out.online) return formatResult(out.message, true);
        return formatResult(out.intent, isTerminalFailureStatus(out.intent.status));
      } catch (err) {
        return formatResult(err instanceof Error ? err.message : String(err), true);
      }
    },
  );

  server.registerTool(
    "vault_request_api_call",
    {
      description:
        "Request a TOTP-gated authenticated HTTP request where the secret credential is injected inside the Proxmox vault and never exposed to the agent.",
      inputSchema: z.object({
        summary: z.string().min(1).max(160),
        secretAlias: z.string().min(1).max(64),
        method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
        url: z.string().url(),
        maxAmountCents: z
          .number()
          .int()
          .nonnegative()
          .optional()
          .describe("Estimated or exact spend in integer USD cents when the API call charges money (enforced against policy caps and shown on the approval screen)."),
        authHeaderName: z.string().default("Authorization"),
        authScheme: z.string().default("Bearer"),
        headers: z.record(z.string(), z.string()).optional(),
        body: z.string().max(100_000).optional(),
        wait: z
          .boolean()
          .default(true)
          .describe(
            "Wait briefly for approval before returning. Set false to return approvalUrl immediately (e.g. for mobile/chat approval), then poll with vault_check_intent.",
          ),
      }),
    },
    async ({ summary, maxAmountCents, wait, ...params }) => {
      try {
        const out = await client.stageAndWait(
          {
            executor: "secret_http",
            summary,
            ...(maxAmountCents !== undefined ? { maxAmountCents } : {}),
            params,
          },
          { wait },
        );
        if (!out.online) return formatResult(out.message, true);
        return formatResult(out.intent, isTerminalFailureStatus(out.intent.status));
      } catch (err) {
        return formatResult(err instanceof Error ? err.message : String(err), true);
      }
    },
  );

  server.registerTool(
    "vault_check_intent",
    {
      description: "Poll status or retrieve completed receipt for a pending intentId.",
      inputSchema: z.object({ intentId: z.string().min(1) }),
    },
    async ({ intentId }) => {
      try {
        return formatResult(await client.getIntent(intentId));
      } catch (err) {
        return formatResult(err instanceof Error ? err.message : String(err), true);
      }
    },
  );

  server.registerTool(
    "vault_cancel_intent",
    {
      description: "Cancel a pending or prepared intent before approval.",
      inputSchema: z.object({ intentId: z.string().min(1) }),
    },
    async ({ intentId }) => {
      try {
        return formatResult(await client.cancelIntent(intentId));
      } catch (err) {
        return formatResult(err instanceof Error ? err.message : String(err), true);
      }
    },
  );

  return server;
}
