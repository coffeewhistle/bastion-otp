import { createHmac, timingSafeEqual, randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import * as z from "zod";
import type { StoredIntent } from "../shared/types.js";
import type { VaultStore } from "./db/store.js";
import {
  executeIsolatedCheckout,
  prepareIsolatedCheckout,
  PrepareCheckoutSchema,
} from "./executors/isolated-checkout.js";
import { executeSecretHttp, SecretHttpInputSchema } from "./executors/secret-http.js";
import { mintSingleUseVirtualCard, VirtualCardInputSchema } from "./executors/virtual-card.js";
import { checkSpendAndIdentityPolicy, type PolicyConfig } from "./policy/policy.js";
import { renderApprovalPage, renderResultPage } from "./web/templates.js";

const StageRequestSchema = z.discriminatedUnion("executor", [
  z.object({
    executor: z.literal("virtual_card"),
    summary: z.string().min(1).max(160),
    params: VirtualCardInputSchema,
  }),
  z.object({
    executor: z.literal("secret_http"),
    summary: z.string().min(1).max(160),
    maxAmountCents: z.number().int().nonnegative().optional(),
    params: SecretHttpInputSchema,
  }),
  z.object({
    executor: z.literal("isolated_checkout"),
    summary: z.string().min(1).max(160),
    mode: z.enum(["prepare", "execute"]),
    preparedIntentId: z.string().optional(),
    params: PrepareCheckoutSchema.optional(),
  }),
]);

/** Upper bound on simultaneously open intents; stops a runaway agent from flooding the operator's phone. */
export const MAX_OPEN_INTENTS = 20;

export interface RunningVaultServer {
  localBaseUrl: string;
  port: number;
  close: () => Promise<void>;
}

export async function createVaultHttpServer(opts: {
  store: VaultStore;
  policy: PolicyConfig;
  clientBearerToken: string;
  browserProfileDir: string;
  privacyApiBaseUrl?: string;
  accountName?: string;
  host?: string;
  port?: number;
}): Promise<RunningVaultServer> {
  const { store, policy, browserProfileDir } = opts;
  const csrfSecret = randomBytes(32);
  const intentEvents = new EventEmitter();
  intentEvents.setMaxListeners(100);
  const checkoutHostPolicy = { allowedHosts: policy.allowedCheckoutHosts, allowPrivate: false };
  const accountName = opts.accountName ?? process.env.BASTION_ACCOUNT_NAME ?? "admin";

  function makeCsrf(approvalToken: string): string {
    return createHmac("sha256", csrfSecret).update(approvalToken).digest("base64url");
  }

  function verifyCsrf(approvalToken: string, candidate: string): boolean {
    const expected = Buffer.from(makeCsrf(approvalToken));
    const actual = Buffer.from(candidate);
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  }

  function checkBearer(req: IncomingMessage): boolean {
    const header = req.headers.authorization ?? "";
    const expected = `Bearer ${opts.clientBearerToken}`;
    const a = Buffer.from(header);
    const b = Buffer.from(expected);
    return a.length === b.length && timingSafeEqual(a, b);
  }

  async function readBody(req: IncomingMessage, maxBytes = 256_000): Promise<string> {
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of req) {
      const buf = chunk as Buffer;
      total += buf.length;
      if (total > maxBytes) throw new Error("Payload too large");
      chunks.push(buf);
    }
    return Buffer.concat(chunks).toString("utf8");
  }

  function sendJson(res: ServerResponse, status: number, body: unknown): void {
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(JSON.stringify(body));
  }

  function sendHtml(res: ServerResponse, status: number, html: string): void {
    res.writeHead(status, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'",
    });
    res.end(html);
  }

  async function firePushNotification(summary: string, approvalUrl: string): Promise<void> {
    if (!policy.notifyWebhookUrl) return;
    try {
      await fetch(policy.notifyWebhookUrl, {
        method: "POST",
        headers: {
          Title: "BastionOTP Approval Needed",
          Click: approvalUrl,
          "Content-Type": "text/plain; charset=utf-8",
        },
        body: `${summary}\n${approvalUrl}`,
        signal: AbortSignal.timeout(4000),
      });
    } catch {
      // Notification failures must never crash vaultd
    }
  }

  async function runClaimedIntent(intent: StoredIntent): Promise<StoredIntent> {
    try {
      const parsedParams = JSON.parse(intent.paramsJson);
      if (intent.executor === "virtual_card") {
        const keySecret = store.getSecretValue("privacy_api_key");
        if (keySecret) {
          const minted = await mintSingleUseVirtualCard({
            privacyApiKey: keySecret.value,
            intentId: intent.id,
            input: parsedParams,
            apiBaseUrl: opts.privacyApiBaseUrl,
          });
          store.appendAudit("virtual_card_minted", { intentId: intent.id, ...minted.auditRecord });
          return store.completeIntent(intent.id, minted.agentResponse);
        }

        const staticCardSecret = store.getSecretValue("__static_capped_card");
        if (staticCardSecret) {
          const validInput = VirtualCardInputSchema.parse(parsedParams);
          const card = JSON.parse(staticCardSecret.value) as {
            pan: string;
            cvv: string;
            expMonth: string;
            expYear: string;
            lastFour: string;
            label?: string;
          };
          store.appendAudit("vaulted_card_released", {
            intentId: intent.id,
            lastFour: card.lastFour,
            merchantLabel: validInput.merchantLabel,
            expectedDomain: validInput.expectedDomain,
            maxAmountCents: validInput.maxAmountCents,
          });
          return store.completeIntent(intent.id, {
            cardToken: "vaulted_static_card",
            pan: card.pan,
            cvv: card.cvv,
            expMonth: card.expMonth,
            expYear: card.expYear,
            lastFour: card.lastFour,
            maxAmountCents: validInput.maxAmountCents,
            singleUse: false,
            source: "vaulted_static_card",
            label: card.label ?? "Vaulted Capped Card",
          });
        }

        throw new Error(
          "No card source configured. Run 'bastion-admin card-set <pan> <MM> <YYYY> <cvv>' or 'bastion-admin secret-set privacy_api_key <KEY> api.privacy.com'.",
        );
      }

      if (intent.executor === "secret_http") {
        const input = SecretHttpInputSchema.parse(parsedParams);
        const secret = store.getSecretValue(input.secretAlias);
        if (!secret) {
          throw new Error(`Vault secret '${input.secretAlias}' not found`);
        }
        const httpOut = await executeSecretHttp({
          secretValue: secret.value,
          allowedHosts: secret.allowedHosts,
          input,
        });
        return store.completeIntent(intent.id, httpOut);
      }

      if (intent.executor === "isolated_checkout") {
        const receipt = await executeIsolatedCheckout({
          userDataDir: browserProfileDir,
          approvedTotalCents: intent.maxAmountCents,
          input: parsedParams,
          hostPolicy: checkoutHostPolicy,
        });
        return store.completeIntent(intent.id, receipt);
      }

      throw new Error(`Unsupported executor`);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Execution error";
      return store.failIntent(intent.id, message);
    } finally {
      intentEvents.emit(`done:${intent.id}`);
    }
  }

  function serializeIntentForClient(intent: StoredIntent): Record<string, unknown> {
    const publicBase = policy.publicBaseUrl.replace(/\/+$/, "");
    return {
      intentId: intent.id,
      status: intent.status,
      executor: intent.executor,
      summary: intent.summary,
      maxAmountCents: intent.maxAmountCents,
      approvalToken: intent.approvalToken,
      approvalUrl: `${publicBase}/approve/${intent.approvalToken}`,
      expiresAtMs: intent.expiresAtMs,
      result: intent.resultJson ? JSON.parse(intent.resultJson) : null,
      error: intent.errorText,
    };
  }

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", "http://127.0.0.1");

      // Public unauthenticated liveness check (leaks zero secrets)
      if (req.method === "GET" && url.pathname === "/healthz") {
        sendJson(res, 200, { ok: true, totpEnrolled: store.isTotpEnrolled() });
        return;
      }

      // Out-of-Band Human Approval Web UI
      if (url.pathname.startsWith("/approve/")) {
        const token = url.pathname.slice("/approve/".length);
        const tailscaleLogin = req.headers["tailscale-user-login"] as string | undefined;
        const intent = token ? store.getIntentByToken(token) : null;
        if (!intent) {
          sendHtml(res, 404, renderResultPage("Intent Not Found", "This approval link is invalid or expired.", false));
          return;
        }

        const idCheck = checkSpendAndIdentityPolicy({
          policy,
          executor: intent.executor,
          requestedAmountCents: 0,
          currentRolling24hCents: 0,
          checkApprovalIdentity: true,
          tailscaleUserLogin: tailscaleLogin,
        });
        if (!idCheck.allowed) {
          sendHtml(res, 403, renderResultPage("Unauthorized", idCheck.reason, false));
          return;
        }

        if (req.method === "GET") {
          sendHtml(
            res,
            200,
            renderApprovalPage({
              intent,
              csrfToken: makeCsrf(token),
              accountName,
            }),
          );
          return;
        }

        if (req.method === "POST") {
          const form = new URLSearchParams(await readBody(req));
          const csrf = form.get("csrf") ?? "";
          if (!verifyCsrf(token, csrf)) {
            sendHtml(res, 403, renderResultPage("Invalid CSRF Token", "Reload the approval page and try again.", false));
            return;
          }

          if (form.get("decision") === "deny") {
            store.denyOrCancelIntent(intent.id, "denied");
            intentEvents.emit(`done:${intent.id}`);
            sendHtml(res, 200, renderResultPage("Action Denied", "The pending agent request has been rejected.", false));
            return;
          }

          const code = form.get("totp") ?? "";
          const claimed = store.verifyAndClaimIntent(token, code);
          if (!claimed.ok) {
            const refreshed = store.getIntentByToken(token)!;
            if (
              claimed.reason === "not_pending" &&
              (refreshed.status === "executing" || refreshed.status === "completed")
            ) {
              sendHtml(
                res,
                200,
                renderResultPage(
                  refreshed.status === "completed" ? "Already Completed" : "Already Executing",
                  "Your approval was already accepted. This duplicate submission was blocked to prevent double execution.",
                  true,
                ),
              );
              return;
            }
            sendHtml(
              res,
              400,
              renderApprovalPage({
                intent: refreshed,
                csrfToken: makeCsrf(token),
                accountName,
                flashError: `Verification failed: ${claimed.reason}`,
              }),
            );
            return;
          }

          const executed = await runClaimedIntent(claimed.intent);
          const ok = executed.status === "completed";
          sendHtml(
            res,
            200,
            renderResultPage(
              ok ? "Approved & Executed" : "Execution Aborted",
              ok
                ? `${executed.summary} completed cleanly.`
                : `Aborted safely: ${executed.errorText ?? "Unknown error"}`,
              ok,
            ),
          );
          return;
        }
      }

      // All /api/* endpoints require client bearer token
      if (!url.pathname.startsWith("/api/")) {
        sendJson(res, 404, { error: "Not found" });
        return;
      }
      if (!checkBearer(req)) {
        sendJson(res, 401, { error: "Unauthorized MCP client token" });
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/capabilities") {
        const cardMode = store.getSecretValue("privacy_api_key")
          ? "privacy_api"
          : store.getSecretValue("__static_capped_card")
            ? "static_card"
            : "unconfigured";
        sendJson(res, 200, {
          totpEnrolled: store.isTotpEnrolled(),
          cardMode,
          enabledExecutors: policy.enabledExecutors,
          maxPerTransactionCents: policy.maxPerTransactionCents,
          maxRolling24hCents: policy.maxRolling24hCents,
          currentRolling24hCents: store.sumRolling24hSpendCents(),
          secretAliases: store.listSecretAliases().filter((s) => !s.alias.startsWith("__")),
        });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/intents") {
        if (!store.isTotpEnrolled()) {
          sendJson(res, 503, { error: "Vault TOTP is not enrolled or emergency-locked" });
          return;
        }
        const parsed = StageRequestSchema.parse(JSON.parse(await readBody(req)));

        const isPromotion = parsed.executor === "isolated_checkout" && parsed.mode === "execute";
        if (!isPromotion && store.countOpenIntents() >= MAX_OPEN_INTENTS) {
          sendJson(res, 429, { error: "Too many open intents; approve, deny or cancel some first" });
          return;
        }

        if (parsed.executor === "isolated_checkout" && parsed.mode === "prepare") {
          if (!parsed.params) {
            sendJson(res, 400, { error: "Missing checkout params" });
            return;
          }
          const quote = await prepareIsolatedCheckout({
            userDataDir: browserProfileDir,
            input: parsed.params,
            hostPolicy: checkoutHostPolicy,
          });
          const policyCheck = checkSpendAndIdentityPolicy({
            policy,
            executor: "isolated_checkout",
            requestedAmountCents: quote.scrapedTotalCents,
            currentRolling24hCents: store.sumRolling24hSpendCents(),
          });
          if (!policyCheck.allowed) {
            sendJson(res, 403, { error: policyCheck.reason });
            return;
          }
          const prepared = store.createIntent({
            executor: "isolated_checkout",
            summary: `${parsed.summary} (Verified total: $${(quote.scrapedTotalCents / 100).toFixed(2)})`,
            params: parsed.params,
            maxAmountCents: quote.scrapedTotalCents,
            ttlSeconds: policy.intentTtlSeconds,
            status: "prepared",
            previewScreenshotBase64: quote.screenshotBase64,
          });
          sendJson(res, 201, {
            ...serializeIntentForClient(prepared),
            scrapedTotalCents: quote.scrapedTotalCents,
            scrapedTotalRaw: quote.scrapedTotalRaw,
            finalUrl: quote.finalUrl,
          });
          return;
        }

        if (parsed.executor === "isolated_checkout" && parsed.mode === "execute") {
          if (!parsed.preparedIntentId) {
            sendJson(res, 400, { error: "Missing preparedIntentId" });
            return;
          }
          const prepared = store.getIntentById(parsed.preparedIntentId);
          if (prepared && prepared.status === "prepared") {
            // Re-check caps at promotion: prepared quotes may have been taken before other spend landed.
            const recheck = checkSpendAndIdentityPolicy({
              policy,
              executor: "isolated_checkout",
              requestedAmountCents: prepared.maxAmountCents,
              currentRolling24hCents: store.sumRolling24hSpendCents(Date.now(), prepared.id),
            });
            if (!recheck.allowed) {
              sendJson(res, 403, { error: recheck.reason });
              return;
            }
          }
          const promoted = store.promotePreparedIntentToPending(parsed.preparedIntentId, policy.intentTtlSeconds);
          if (!promoted) {
            sendJson(res, 404, { error: "Prepared intent not found, expired, or already used" });
            return;
          }
          const out = serializeIntentForClient(promoted);
          void firePushNotification(promoted.summary, String(out.approvalUrl));
          sendJson(res, 200, out);
          return;
        }

        const requestedCents =
          parsed.executor === "virtual_card"
            ? parsed.params.maxAmountCents
            : parsed.executor === "secret_http"
              ? (parsed.maxAmountCents ?? 0)
              : 0;
        const policyCheck = checkSpendAndIdentityPolicy({
          policy,
          executor: parsed.executor,
          requestedAmountCents: requestedCents,
          currentRolling24hCents: store.sumRolling24hSpendCents(),
        });
        if (!policyCheck.allowed) {
          sendJson(res, 403, { error: policyCheck.reason });
          return;
        }

        const created = store.createIntent({
          executor: parsed.executor,
          summary: parsed.summary,
          params: parsed.params,
          maxAmountCents: requestedCents,
          ttlSeconds: policy.intentTtlSeconds,
        });
        const serialized = serializeIntentForClient(created);
        void firePushNotification(created.summary, String(serialized.approvalUrl));
        sendJson(res, 201, serialized);
        return;
      }

      const waitMatch = url.pathname.match(/^\/api\/intents\/([^/]+)\/wait$/);
      if (req.method === "GET" && waitMatch) {
        const intentId = waitMatch[1]!;
        const timeoutMs = Math.min(Number(url.searchParams.get("timeoutMs") ?? "85000"), 90_000);
        const current = store.getIntentById(intentId);
        if (!current) {
          sendJson(res, 404, { error: "Intent not found" });
          return;
        }
        if (!["pending", "executing"].includes(current.status)) {
          sendJson(res, 200, serializeIntentForClient(current));
          return;
        }

        await new Promise<void>((resolve) => {
          const timer = setTimeout(() => {
            intentEvents.off(`done:${intentId}`, onDone);
            resolve();
          }, timeoutMs);
          function onDone() {
            clearTimeout(timer);
            resolve();
          }
          intentEvents.once(`done:${intentId}`, onDone);
        });

        sendJson(res, 200, serializeIntentForClient(store.getIntentById(intentId)!));
        return;
      }

      const singleMatch = url.pathname.match(/^\/api\/intents\/([^/]+)$/);
      if (req.method === "GET" && singleMatch) {
        const found = store.getIntentById(singleMatch[1]!);
        if (!found) {
          sendJson(res, 404, { error: "Intent not found" });
          return;
        }
        sendJson(res, 200, serializeIntentForClient(found));
        return;
      }

      if (req.method === "DELETE" && singleMatch) {
        const cancelled = store.denyOrCancelIntent(singleMatch[1]!, "cancelled");
        if (!cancelled) {
          sendJson(res, 409, { error: "Intent cannot be cancelled" });
          return;
        }
        intentEvents.emit(`done:${cancelled.id}`);
        sendJson(res, 200, serializeIntentForClient(cancelled));
        return;
      }

      sendJson(res, 404, { error: "Unknown route" });
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Internal server error";
      sendJson(res, 400, { error: msg });
    }
  });

  const bindHost = opts.host ?? "127.0.0.1";
  const bindPort = opts.port ?? 8787;
  await new Promise<void>((resolve) => server.listen(bindPort, bindHost, resolve));
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Failed to bind server");
  }

  return {
    localBaseUrl: `http://${bindHost}:${address.port}`,
    port: address.port,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}
