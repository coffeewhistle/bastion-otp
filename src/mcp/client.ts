import { spawn } from "node:child_process";

export interface ClientIntentView {
  intentId: string;
  status: string;
  executor: string;
  summary: string;
  maxAmountCents: number;
  approvalUrl: string;
  expiresAtMs: number;
  result: unknown;
  error: string | null;
  scrapedTotalCents?: number;
  scrapedTotalRaw?: string;
}

export function openUrlInDesktopBrowser(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return;
  }
  const isHttps = parsed.protocol === "https:";
  const isLocalHttp =
    parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost");
  if (!isHttps && !isLocalHttp) return;

  try {
    if (process.platform === "win32") {
      // rundll32 avoids cmd.exe shell parsing of URL metacharacters
      const child = spawn("rundll32.exe", ["url.dll,FileProtocolHandler", parsed.href], {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
      });
      child.unref();
    } else if (process.platform === "darwin") {
      const child = spawn("open", [parsed.href], { detached: true, stdio: "ignore" });
      child.unref();
    } else {
      const child = spawn("xdg-open", [parsed.href], { detached: true, stdio: "ignore" });
      child.unref();
    }
  } catch {
    // Non-interactive session; ignore silently
  }
}

async function parseJsonSafe(res: Response): Promise<Record<string, unknown>> {
  const text = await res.text();
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new Error(`Vault returned non-JSON response (HTTP ${res.status})`);
  }
}

export class VaultBridgeClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly connectTimeoutMs: number;
  private readonly waitTimeoutMs: number;
  private readonly onApprovalUrl?: (url: string) => void;

  constructor(opts: {
    vaultBaseUrl: string;
    clientBearerToken: string;
    connectTimeoutMs?: number;
    waitTimeoutMs?: number;
    onApprovalUrl?: (url: string) => void;
  }) {
    this.baseUrl = opts.vaultBaseUrl.replace(/\/+$/, "");
    this.token = opts.clientBearerToken;
    this.connectTimeoutMs = opts.connectTimeoutMs ?? 2000;
    this.waitTimeoutMs = opts.waitTimeoutMs ?? 25_000;
    this.onApprovalUrl = opts.onApprovalUrl;
  }

  private offlineMessage(detail: string): { online: false; message: string } {
    return {
      online: false,
      message: `BastionOTP is currently offline or disabled (${detail}). Proceed normally without vaulted actions or ask the user directly.`,
    };
  }

  async getCapabilitiesSafe(): Promise<
    { online: true; capabilities: Record<string, unknown> } | { online: false; message: string }
  > {
    if (!this.baseUrl || !this.token) {
      return this.offlineMessage("BASTION_VAULT_URL / BASTION_CLIENT_TOKEN not configured");
    }
    try {
      const res = await fetch(`${this.baseUrl}/api/capabilities`, {
        headers: { Authorization: `Bearer ${this.token}` },
        signal: AbortSignal.timeout(this.connectTimeoutMs),
      });
      if (!res.ok) {
        return this.offlineMessage(`HTTP ${res.status}`);
      }
      return { online: true, capabilities: (await res.json()) as Record<string, unknown> };
    } catch (err) {
      return this.offlineMessage(err instanceof Error ? err.message : "unreachable");
    }
  }

  async stageOnly(payload: Record<string, unknown>): Promise<
    { online: true; intent: ClientIntentView } | { online: false; message: string }
  > {
    if (!this.baseUrl || !this.token) {
      return this.offlineMessage("unconfigured");
    }
    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}/api/intents`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(Math.max(this.connectTimeoutMs, 30_000)),
      });
    } catch (err) {
      return this.offlineMessage(err instanceof Error ? err.message : "unreachable");
    }

    const body = await parseJsonSafe(res);
    if (!res.ok) {
      throw new Error(String(body.error ?? `Vault rejected request (HTTP ${res.status})`));
    }
    return { online: true, intent: body as unknown as ClientIntentView };
  }

  async stageAndWait(
    payload: Record<string, unknown>,
    opts?: { wait?: boolean },
  ): Promise<{ online: true; intent: ClientIntentView } | { online: false; message: string }> {
    const staged = await this.stageOnly(payload);
    if (!staged.online) return staged;

    if (staged.intent.status === "pending" && staged.intent.approvalUrl) {
      this.onApprovalUrl?.(staged.intent.approvalUrl);
    }

    const shouldWait = opts?.wait ?? true;
    if (!shouldWait || this.waitTimeoutMs <= 0 || staged.intent.status !== "pending") {
      return staged;
    }

    try {
      const waitRes = await fetch(
        `${this.baseUrl}/api/intents/${encodeURIComponent(staged.intent.intentId)}/wait?timeoutMs=${this.waitTimeoutMs}`,
        {
          headers: { Authorization: `Bearer ${this.token}` },
          signal: AbortSignal.timeout(this.waitTimeoutMs + 5000),
        },
      );
      if (waitRes.ok) {
        const waited = (await parseJsonSafe(waitRes)) as unknown as ClientIntentView;
        return { online: true, intent: waited };
      }
    } catch {
      // Proxy timeout (e.g. Tailscale Serve 502) or transient disconnect while waiting:
      // fall through and return the latest/staged pending intent so the caller gets approvalUrl.
    }

    try {
      return { online: true, intent: await this.getIntent(staged.intent.intentId) };
    } catch {
      return staged;
    }
  }

  async getIntent(intentId: string): Promise<ClientIntentView> {
    const res = await fetch(`${this.baseUrl}/api/intents/${encodeURIComponent(intentId)}`, {
      headers: { Authorization: `Bearer ${this.token}` },
      signal: AbortSignal.timeout(this.connectTimeoutMs),
    });
    const body = await parseJsonSafe(res);
    if (!res.ok) throw new Error(String(body.error ?? `HTTP ${res.status}`));
    return body as unknown as ClientIntentView;
  }

  async cancelIntent(intentId: string): Promise<ClientIntentView> {
    const res = await fetch(`${this.baseUrl}/api/intents/${encodeURIComponent(intentId)}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${this.token}` },
      signal: AbortSignal.timeout(this.connectTimeoutMs),
    });
    const body = await parseJsonSafe(res);
    if (!res.ok) throw new Error(String(body.error ?? `HTTP ${res.status}`));
    return body as unknown as ClientIntentView;
  }
}
