import { type ChildProcessWithoutNullStreams, execFileSync, spawn } from "node:child_process";
import { mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Built inside the repo (under node_modules/.cache) so the compiled ESM can resolve its dependencies,
// and separate from dist/ so running the test never clobbers a developer's build.
const buildDir = join(repoRoot, "node_modules", ".cache", "bastion-mcp-stdio-e2e");
const entry = join(buildDir, "mcp", "index.js");

const EXPECTED_TOOLS = [
  "vault_cancel_intent",
  "vault_check_intent",
  "vault_execute_checkout",
  "vault_list_capabilities",
  "vault_prepare_checkout",
  "vault_request_api_call",
  "vault_request_virtual_card",
];

interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: number;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

/** Minimal newline-delimited JSON-RPC client for the MCP stdio transport (no extra dependency). */
class StdioMcpSession {
  private nextId = 1;
  private buffer = "";
  private readonly pending = new Map<number, (msg: JsonRpcMessage) => void>();
  readonly child: ChildProcessWithoutNullStreams;
  stderr = "";

  constructor(env: Record<string, string>) {
    this.child = spawn(process.execPath, [entry], {
      // Never inherit the developer's real vault configuration or open browsers.
      env: { PATH: process.env.PATH ?? "", BASTION_AUTO_OPEN: "false", ...env },
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
    });
    this.child.stdout.setEncoding("utf8");
    this.child.stdout.on("data", (chunk: string) => this.onStdout(chunk));
    this.child.stderr.setEncoding("utf8");
    this.child.stderr.on("data", (chunk: string) => {
      this.stderr += chunk;
    });
  }

  private onStdout(chunk: string): void {
    this.buffer += chunk;
    let newline: number;
    while ((newline = this.buffer.indexOf("\n")) >= 0) {
      const line = this.buffer.slice(0, newline).trim();
      this.buffer = this.buffer.slice(newline + 1);
      if (!line) continue;
      const msg = JSON.parse(line) as JsonRpcMessage;
      if (msg.id !== undefined) this.pending.get(msg.id)?.(msg);
    }
  }

  request(method: string, params: Record<string, unknown> = {}, timeoutMs = 10_000): Promise<JsonRpcMessage> {
    const id = this.nextId++;
    return new Promise((resolveMsg, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timed out waiting for '${method}' response. stderr: ${this.stderr}`));
      }, timeoutMs);
      this.pending.set(id, (msg) => {
        clearTimeout(timer);
        this.pending.delete(id);
        resolveMsg(msg);
      });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  notify(method: string, params: Record<string, unknown> = {}): void {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  }

  async initialize(): Promise<JsonRpcMessage> {
    const res = await this.request("initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "bastion-stdio-e2e", version: "0.0.0" },
    });
    this.notify("notifications/initialized");
    return res;
  }

  get alive(): boolean {
    return this.child.exitCode === null && this.child.signalCode === null;
  }

  /** Reliable on Windows, macOS and Linux: close stdin, terminate, then force-kill if still alive. */
  async close(): Promise<void> {
    if (!this.alive) return;
    const exited = new Promise<void>((done) => this.child.once("exit", () => done()));
    this.child.stdin.end();
    this.child.kill();
    const force = setTimeout(() => {
      if (this.alive) this.child.kill("SIGKILL");
    }, 2_000);
    await exited;
    clearTimeout(force);
  }
}

describe("bastion-mcp over a real stdio transport", () => {
  const sessions: StdioMcpSession[] = [];

  function start(env: Record<string, string>): StdioMcpSession {
    const session = new StdioMcpSession(env);
    sessions.push(session);
    return session;
  }

  beforeAll(() => {
    rmSync(buildDir, { recursive: true, force: true });
    mkdirSync(buildDir, { recursive: true });
    // Run tsc through node directly: no shell, so nothing here depends on npx/cmd.exe.
    execFileSync(
      process.execPath,
      [
        join(repoRoot, "node_modules", "typescript", "bin", "tsc"),
        "-p",
        join(repoRoot, "tsconfig.build.json"),
        "--outDir",
        buildDir,
        "--declaration",
        "false",
      ],
      { cwd: repoRoot, stdio: "pipe" },
    );
  }, 120_000);

  afterEach(async () => {
    await Promise.all(sessions.splice(0).map((s) => s.close()));
  });

  afterAll(() => {
    rmSync(buildDir, { recursive: true, force: true });
  });

  it("initializes and lists all 7 vault_* tools", async () => {
    const session = start({
      BASTION_VAULT_URL: "http://127.0.0.1:1",
      BASTION_CLIENT_TOKEN: "unused-token",
    });

    const init = await session.initialize();
    expect(init.error).toBeUndefined();
    expect((init.result as { serverInfo?: { name?: string } }).serverInfo?.name).toBe("bastion-otp");

    const list = await session.request("tools/list");
    expect(list.error).toBeUndefined();
    const names = ((list.result as { tools: Array<{ name: string }> }).tools ?? []).map((t) => t.name).sort();
    expect(names).toEqual(EXPECTED_TOOLS);
  });

  it("returns isError within 2.5s for vault_list_capabilities against an unreachable vault, without crashing", async () => {
    const session = start({
      BASTION_VAULT_URL: "http://127.0.0.1:1", // closed port, as if the LXC were destroyed
      BASTION_CLIENT_TOKEN: "unused-token",
    });
    await session.initialize();

    const started = performance.now();
    const call = await session.request("tools/call", { name: "vault_list_capabilities", arguments: {} }, 5_000);
    const elapsedMs = performance.now() - started;

    expect(elapsedMs).toBeLessThan(2_500);
    expect(call.error).toBeUndefined();
    const result = call.result as { isError?: boolean; content: Array<{ type: string; text: string }> };
    expect(result.isError).toBe(true);
    expect(result.content[0]?.text).toContain("offline or disabled");

    // The child survived and still serves requests.
    expect(session.alive).toBe(true);
    const list = await session.request("tools/list");
    expect(list.error).toBeUndefined();
  });

  it("boots and answers tools/list with no vault configuration at all", async () => {
    const session = start({});
    await session.initialize();
    const list = await session.request("tools/list");
    const names = ((list.result as { tools: Array<{ name: string }> }).tools ?? []).map((t) => t.name).sort();
    expect(names).toEqual(EXPECTED_TOOLS);

    const call = await session.request("tools/call", { name: "vault_list_capabilities", arguments: {} });
    expect((call.result as { isError?: boolean }).isError).toBe(true);
    expect(session.alive).toBe(true);
  });

  it("terminates its child process when the test closes the session", async () => {
    const session = start({ BASTION_VAULT_URL: "http://127.0.0.1:1", BASTION_CLIENT_TOKEN: "x" });
    await session.initialize();
    expect(session.alive).toBe(true);
    await session.close();
    expect(session.alive).toBe(false);
  });
});
