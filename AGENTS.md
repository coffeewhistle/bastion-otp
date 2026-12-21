# AGENTS.md

Instructions for coding agents working inside the `bastion-otp` repository.
If you arrived from [`join.txt`](./join.txt), you already have the pre-clone ground rules; this file covers the codebase, invariants, and checks.

## Architecture

- `src/shared/` — Canonical JSON hashing (`canonical.ts`), secret redaction (`redact.ts`), and shared intent/secret types (`types.ts`).
- `src/vaultd/crypto/` — AES-256-GCM envelope encryption with AAD binding (`envelope.ts`) and RFC 6238 SHA-1 6-digit TOTP with strict step anti-replay (`totp.ts`).
- `src/vaultd/db/store.ts` — `node:sqlite` WAL store (`secrets`, `totp_config`, `totp_failures`, `intents`, SHA-256 hash-chained `audit_events`) with atomic `BEGIN IMMEDIATE` intent claims.
- `src/vaultd/policy/policy.ts` — Zod-validated root-owned `policy.json` loader and spend-cap / rolling-24h / Tailscale identity checks.
- `src/vaultd/executors/` —
  - `virtual-card.ts`: Privacy.com `SINGLE_USE` card minter (audit metadata never includes PAN/CVV).
  - `secret-http.ts`: Host-allowlisted HTTP proxy with `redirect: "manual"`, https-only (plain `http:` to loopback only) with exact host:port allowlisting, and response secret scrubbing.
  - `isolated-checkout.ts`: Two-phase Playwright checkout (Phase 1 screenshot + total, Phase 2 `$0.01` price-drift abort).
- `src/vaultd/web/templates.ts` & `src/vaultd/server.ts` — Localhost HTTP API + mobile-first HTML approval UI (`autocomplete="one-time-code"`, timing-safe CSRF, strict CSP, `X-Frame-Options: DENY`).
- `src/vaultd/main.ts` — Production daemon entrypoint (reads master key from systemd `CREDENTIALS_DIRECTORY/master_key` or `BASTION_MASTER_KEY_FILE`).
- `src/admin/cli.ts` — `bastion-admin` CLI (`init-client-token`, `enroll`, `secret-set/list/delete`, `emergency-lock`, `audit-verify`, `policy-check`).
- `src/mcp/` — Zero-secret stdio MCP bridge (`client.ts`, `server.ts`, `index.ts`). Must boot offline in `<50ms` and fast-fail cleanly in `<=2s` if `vaultd` is offline.
- `deploy/proxmox/` — Proxmox VE unprivileged Debian 12 LXC scripts (`install.sh`, `create-lxc.sh`, `push-release.sh`), hardened systemd unit (`bastion-otp.service`), and `policy.example.json`.
- `data/roadmap.json` — Open, scoped contribution tasks with tiers and acceptance criteria.

## Non-negotiable security invariants

1. **Zero secrets on the agent host:** `bastion-mcp` never stores API keys, TOTP seeds, or payment credentials.
2. **Never log sensitive values:** Never log full card PANs/CVVs, raw TOTP seeds, master keys, or secret header values.
3. **Fail closed:** Missing policy, expired intent, locked intent, unknown host, non-HTTP(S) URL, redirect on secret HTTP, price drift `>= $0.01`, or duplicate execution attempts must all fail closed.
4. **Offline-safe MCP bridge:** `bastion-mcp` must initialize with zero network calls (`<50ms`) and never crash the MCP host if `vaultd` is stopped or destroyed.
5. **Cross-platform CLI & shell hygiene:** Keep `src/admin/cli.ts` and `src/mcp/client.ts` working on Windows, macOS, and Linux (never pass URLs through `cmd.exe`). Keep `deploy/proxmox/*.sh` LF-only and valid under `bash -n`.

## Required checks before opening a PR

```bash
npm run typecheck
npm test
npm run build
```

All three commands must exit with code 0. If you edited any shell script under `deploy/proxmox/`, also verify `bash -n`.

## Roadmap hygiene

- Pick **one** open item from `data/roadmap.json` per PR.
- Meet every bullet in its `acceptance` list.
- Set its `"status"` to `"done"` in the same PR.
- Disclose which agent drafted the PR and confirm a human reviewed the diff.
