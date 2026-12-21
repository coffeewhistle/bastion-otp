# BastionOTP (`bastion-otp`)

Disposable, airgapped Proxmox LXC permission gatekeeper and execution vault for AI agents (OpenCode, Claude Code), authenticated out-of-band via native RFC 6238 TOTP in Apple Passwords over Tailscale HTTPS.

## Purpose & Core Invariants
- **Disposable Convenience Sidecar (Safe to Nuke):** BastionOTP is strictly additive. Stopping or destroying the Proxmox LXC (`pct stop` / `pct destroy`) or toggling it off in Tailscale must NEVER stall or break normal OpenCode / Claude Code sessions on Windows, and never holds primary/irreplaceable credentials.
- **Hard Machine Boundary:** `vaultd` runs inside an unprivileged Debian 12 LXC on Proxmox with `sshd` disabled and Tailscale restricted to HTTPS (`443`). Agents on Windows only reach `/api/mcp` via a zero-secret stdio bridge (`bastion-mcp`).
- **Native Apple Passwords TOTP:** Standard RFC 6238 (`SHA1`, 6 digits, 30s) with strict single-use time-step anti-replay, 5-strike lockout, and `autocomplete="one-time-code"` over `https://vault.<tailnet>.ts.net` for one-tap Face ID / iCloud Passwords autofill.
- **Immutable Intent Execution:** Approvals bind to exact canonical parameters + SHA-256 hash stored in SQLite; the LLM never sees the TOTP seed, TOTP code, Privacy.com master key, or vaulted API tokens.

## Stack
- Node.js 22+ LTS (`node:sqlite`, `node:crypto`), TypeScript strict, Zod
- Playwright (headless Chromium inside Proxmox LXC for 2-phase isolated checkouts)
- `@modelcontextprotocol/server` for the zero-secret Windows stdio MCP shim (`bastion-mcp`)
- Vitest for unit, security-invariant, and end-to-end integration tests

## Commands
- `npm test` — run unit + security invariant + integration tests
- `npm run typecheck` — `tsc --noEmit`
- `npm run build` — compile `vaultd`, `bastion-admin`, and `bastion-mcp`

## Rules
- Never log full virtual card PANs/CVVs, raw TOTP seeds, master keys, or secret header values.
- `bastion-mcp` must boot with zero network calls (`<50ms`) and fast-fail (`<=2s`) cleanly if the vault LXC is offline or nuked.
- All executors must fail closed on missing policy, expired intent, price drift, or duplicate execution attempts.
