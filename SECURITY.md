# Security Policy

## Security Architecture & Invariants

BastionOTP is designed around a **hard machine boundary** between untrusted/agentic workstation sessions and privileged actions:

1. **Zero Secrets on the Agent Host:** The local stdio MCP bridge (`bastion-mcp`) stores no API keys, no TOTP seeds, and no payment credentials. It holds only a revocable client bearer token that can *stage* intents, never *approve* or *execute* them.
2. **Out-of-Band Express TOTP (RFC 6238):** Every privileged execution requires a live 6-digit TOTP code verified on the isolated vault host, with:
   - Strict single-use step anti-replay (`T <= lastConsumedStep` rejected)
   - 3-strike per-intent lock and 5-strike rolling 5-minute global lockout
   - Synchronizer CSRF token + optional `Tailscale-User-Login` identity allowlist
3. **Immutable Intent Binding:** Parameters are canonicalized and SHA-256 hashed at staging time. Approval transitions `pending -> executing` inside a SQLite `BEGIN IMMEDIATE` transaction so concurrent retries cannot double-execute.
4. **Root-Owned Policy Ceilings:** `/etc/bastion-otp/policy.json` is root-owned and read-only to the unprivileged `bastion` service user. Per-transaction caps, rolling 24-hour spend limits, and enabled executors cannot be raised via MCP or the web UI—even with a valid TOTP code.
5. **Split Master Key:** Secrets and the TOTP seed are encrypted at rest with AES-256-GCM (context-bound AAD) using a 256-bit key injected via systemd `LoadCredential=`.
6. **Zero-Leak Response Scrubbing & Audit Chain:** `secret_http` enforces per-secret host allowlists and scrubs raw, URL-encoded, and Base64 variants of the secret from responses. All state transitions are appended to a SHA-256 hash-chained `audit_events` table verifiable via `bastion-admin audit-verify`.
7. **Price-Drift Protection:** Two-phase Playwright checkouts capture a vault-verified screenshot and total before approval, then re-verify the live DOM total immediately before clicking submit—aborting if the total increased by even `$0.01`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Instead, use GitHub's **Private Vulnerability Reporting** ("Security" tab → "Report a vulnerability") or contact the maintainer privately with reproduction steps and impact assessment.
