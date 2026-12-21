# BastionOTP

An isolated MCP execution vault that gates sensitive AI agent actions behind a 6-digit TOTP code from your authenticator app.

[![Node >=22.13](https://img.shields.io/badge/node-%3E%3D22.13-brightgreen)](https://nodejs.org)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-orange.svg)](./LICENSE)

I wanted my coding agents (OpenCode, Claude Code, Cursor, etc.) to be able to call authenticated APIs or complete capped purchases without leaving raw API keys or credit cards on my workstation. Putting secrets in `.mcp.json` or a local `.env` means one bad prompt injection can read them or abuse them silently.

BastionOTP splits the setup across two machines:

1. **`bastion-mcp`** runs locally over stdio on your workstation. It holds no API keys, no TOTP seed, and no payment info—just a revocable bearer token that can *stage* a request, never approve it. It boots offline in under 50ms, so if the vault box is off or destroyed, your editor/agent keeps working normally and `vault_*` calls fail cleanly in ~2s.
2. **`vaultd`** runs on a separate Linux box or unprivileged Proxmox LXC (with `sshd` disabled, behind `tailscale serve` HTTPS). When an agent stages an action, you get an approval link with the exact parameters, dollar cap, and (for checkouts) a screenshot taken by the vault's own browser. You approve it with a single-use 6-digit code from Apple Passwords, 1Password, Bitwarden, Google Authenticator, or Authy.

Because the approval form uses `autocomplete="one-time-code"` over HTTPS, iPhone Safari (Face ID + Apple Passwords) and desktop password managers can autofill the 6-digit code in one tap.

## What it can gate

| MCP Tool | What it does |
|---|---|
| `vault_list_capabilities` | Checks if the vault is online and returns enabled executors, spend caps, rolling 24h spend, and configured secret *aliases* (never values). |
| `vault_request_api_call` | Runs an HTTP request from the vault host using a named secret alias. Enforces per-secret host allowlists, disables redirects, and scrubs echoed secrets (raw, URL-encoded, Base64) from the response. |
| `vault_request_virtual_card` | Mints a `SINGLE_USE` Privacy.com virtual card capped at `maxAmountCents`. Audit logs store only the card token and last four digits. |
| `vault_prepare_checkout` | Phase 1 (read-only): loads `checkoutUrl` in the vault's isolated headless Chromium, scrapes the total, and takes a review screenshot. |
| `vault_execute_checkout` | Phase 2 (TOTP-gated): shows you the Phase 1 screenshot and total, then re-checks the live page total right before clicking submit. Aborts if the total increased by even `$0.01`. |
| `vault_check_intent` | Checks status or fetches the result of a staged intent. |
| `vault_cancel_intent` | Cancels a pending or prepared intent before approval. |

## Security model (short version)

- **Hard machine boundary:** Secrets, the TOTP seed, and Playwright checkout profiles live on the vault host, encrypted at rest with AES-256-GCM. The master key is root-owned (`0400`) and passed into `vaultd` via systemd `LoadCredential=`.
- **Single-use TOTP:** Standard RFC 6238 (`SHA1`, 6 digits, 30s) with ±1 step clock-drift tolerance, strict replay rejection (`T <= lastConsumedStep`), 3-strike per-intent lock, and 5-strike rolling 5-minute global lockout.
- **Root-owned policy caps:** Per-transaction and rolling 24h spend ceilings live in `/etc/bastion-otp/policy.json` (read-only to the `bastion` user). Neither the MCP client nor the approval UI can raise them.
- **Atomic execution & audit trail:** Intent parameters are canonicalized and SHA-256 hashed at creation. Approval transitions `pending -> executing` inside a SQLite `BEGIN IMMEDIATE` transaction so retries cannot double-execute. Every transition is written to a SHA-256 hash-chained `audit_events` table (`bastion-admin audit-verify`).

See [SECURITY.md](./SECURITY.md) for the full list of invariants.

## Requirements

- Node.js 22.13+ (uses built-in `node:sqlite` and `node:crypto`, no external database)
- Chromium via Playwright (only needed if you use `isolated_checkout` or run the full test suite)

## Build and test locally

```bash
git clone https://github.com/coffeewhistle/bastion-otp.git
cd bastion-otp
npm install
npx playwright install chromium
npm test
npm run build
```

### Quick local dry run (no Proxmox or Tailscale needed)

If you want to try the flow on localhost before deploying to a separate box:

```bash
mkdir -p ./tmp-vault
openssl rand -hex 32 > ./tmp-vault/master.key

cat > ./tmp-vault/policy.json <<'EOF'
{
  "publicBaseUrl": "http://127.0.0.1:8787",
  "maxPerTransactionCents": 10000,
  "maxRolling24hCents": 25000,
  "intentTtlSeconds": 600,
  "requireTailscaleIdentity": false,
  "allowedTailscaleUsers": [],
  "enabledExecutors": ["virtual_card", "isolated_checkout", "secret_http"]
}
EOF

export BASTION_DATA_DIR=./tmp-vault
export BASTION_MASTER_KEY_FILE=./tmp-vault/master.key
export BASTION_POLICY_FILE=./tmp-vault/policy.json

# 1. Generate the MCP client bearer token
node dist/admin/cli.js init-client-token

# 2. Scan the QR code with your authenticator app and confirm one 6-digit code
node dist/admin/cli.js enroll --account admin

# 3. Start vaultd on 127.0.0.1:8787
node dist/vaultd/main.js
```

For real use, run `vaultd` on a separate machine so the agent host cannot read `master.key` or `vault.db`.

## Production deploy (Proxmox LXC + Tailscale)

Package a release tarball from your built repo:

```bash
tar -czf bastion-otp-release.tar.gz package.json package-lock.json dist deploy
```

Copy `deploy/proxmox/create-lxc.sh`, `deploy/proxmox/push-release.sh`, and `bastion-otp-release.tar.gz` to your Proxmox host, then run:

```bash
CTID=240 bash create-lxc.sh
bash push-release.sh 240 bastion-otp-release.tar.gz

pct exec 240 -- tailscale up --hostname=bastion
pct exec 240 -- tailscale serve --bg 8787
```

`create-lxc.sh` spins up an unprivileged Debian 12 container, disables and masks `sshd` (all admin happens over `pct exec`), installs Node 22 + Tailscale, and generates a `0400 root:root` master key at `/etc/bastion-otp/master.key`.

Next, edit `/etc/bastion-otp/policy.json` (`pct exec -it 240 -- nano /etc/bastion-otp/policy.json`) to set your `https://bastion.<tailnet>.ts.net` URL, `allowedTailscaleUsers`, and spend limits. Then enroll and start the service:

```bash
# Scan QR with your authenticator app (save https://bastion.<tailnet>.ts.net on the entry for one-tap autofill)
pct exec -it 240 -- node /opt/bastion-otp/dist/admin/cli.js enroll --account admin

# Mint the client token for your workstation's MCP config
pct exec 240 -- node /opt/bastion-otp/dist/admin/cli.js init-client-token

# Optional: add scoped API keys (host-allowlisted)
pct exec 240 -- node /opt/bastion-otp/dist/admin/cli.js secret-set privacy_api_key "<KEY>" api.privacy.com

# Start the sandboxed systemd unit
pct exec 240 -- systemctl enable --now bastion-otp.service
```

> **Not using Proxmox?** `deploy/proxmox/bastion-otp.service` is a standard hardened systemd unit. You can run the same setup on any Debian/Ubuntu VM or Raspberry Pi.

## Connect your MCP client

Point Claude Code, OpenCode, Cursor, or Claude Desktop at `dist/mcp/index.js`:

```json
{
  "mcpServers": {
    "bastion-otp": {
      "command": "node",
      "args": ["/path/to/bastion-otp/dist/mcp/index.js"],
      "env": {
        "BASTION_VAULT_URL": "https://bastion.<tailnet>.ts.net",
        "BASTION_CLIENT_TOKEN": "<token from init-client-token>",
        "BASTION_AUTO_OPEN": "true"
      }
    }
  }
}
```

## Kill switches

Stopping or deleting the vault container never breaks your MCP host:

- **From your phone:** disable or remove the `bastion` device in the Tailscale app.
- **Soft lock (keeps container up, blocks all approvals):** `pct exec 240 -- node /opt/bastion-otp/dist/admin/cli.js emergency-lock on`
- **Verify audit log:** `pct exec 240 -- node /opt/bastion-otp/dist/admin/cli.js audit-verify`
- **Stop / wipe:** `pct stop 240` or `pct destroy 240 --purge` (and revoke any scoped API keys you put inside).

## License

[MIT + NO CLAUDE License (MITNC-1.0)](./LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`)
