import type { StoredIntent } from "../../shared/types.js";

export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatUsd(cents: number): string {
  return `$${(cents / 100).toFixed(2)}`;
}

export function renderApprovalPage(params: {
  intent: StoredIntent;
  csrfToken: string;
  accountName: string;
  flashError?: string;
}): string {
  const { intent, csrfToken, accountName, flashError } = params;
  const prettyParams = escapeHtml(JSON.stringify(JSON.parse(intent.paramsJson), null, 2));
  const amountBadge =
    intent.maxAmountCents > 0
      ? `<div class="amount">${escapeHtml(formatUsd(intent.maxAmountCents))} <span>hard cap</span></div>`
      : `<div class="amount neutral">Non-Spend Gate</div>`;

  const screenshotBlock = intent.previewScreenshotBase64
    ? `<div class="preview">
         <div class="label">Vault-Verified Checkout Screenshot</div>
         <img src="data:image/png;base64,${intent.previewScreenshotBase64}" alt="Checkout preview" />
       </div>`
    : "";

  const errorBanner = flashError ? `<div class="error">${escapeHtml(flashError)}</div>` : "";

  const isActionable = intent.status === "pending";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>BastionOTP Approval</title>
  <style>
    :root { color-scheme: dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { margin: 0; background: #0b0f17; color: #e5e7eb; display: flex; justify-content: center; padding: 20px; }
    .card { width: 100%; max-width: 480px; background: #131a27; border: 1px solid #263248; border-radius: 16px; padding: 22px; box-sizing: border-box; }
    .eyebrow { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #93c5fd; font-weight: 600; }
    h1 { font-size: 20px; margin: 6px 0 14px; line-height: 1.3; }
    .amount { font-size: 32px; font-weight: 700; color: #34d399; margin-bottom: 16px; }
    .amount span { font-size: 13px; font-weight: 500; color: #9ca3af; }
    .amount.neutral { font-size: 20px; color: #fbbf24; }
    .label { font-size: 12px; color: #9ca3af; margin-bottom: 6px; text-transform: uppercase; }
    pre { background: #090d14; border: 1px solid #1f2937; border-radius: 10px; padding: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; font-size: 12.5px; color: #d1d5db; }
    .preview img { width: 100%; border-radius: 10px; border: 1px solid #374151; margin-bottom: 14px; }
    .error { background: #451a1a; border: 1px solid #dc2626; color: #fecaca; padding: 10px 12px; border-radius: 10px; margin-bottom: 14px; font-size: 14px; }
    .info { background: #064e3b; border: 1px solid #059669; color: #d1fae5; padding: 10px 12px; border-radius: 10px; margin-bottom: 14px; font-size: 14px; }
    .totp-input { width: 100%; box-sizing: border-box; font-size: 28px; letter-spacing: 0.3em; text-align: center; padding: 12px; border-radius: 12px; border: 1px solid #3b82f6; background: #090d14; color: #fff; margin-bottom: 14px; }
    .actions { display: flex; flex-direction: row-reverse; gap: 10px; }
    button { flex: 1; padding: 13px; border-radius: 12px; border: none; font-size: 15px; font-weight: 600; cursor: pointer; }
    .approve { background: #2563eb; color: white; }
    .deny { background: #1f2937; color: #fca5a5; border: 1px solid #374151; flex: 0.45; }
    .meta { font-size: 11px; color: #6b7280; margin-top: 14px; word-break: break-all; }
  </style>
</head>
<body>
  <main class="card">
    <div class="eyebrow">BastionOTP • ${escapeHtml(intent.executor)}</div>
    <h1>${escapeHtml(intent.summary)}</h1>
    ${amountBadge}
    ${errorBanner}
    ${screenshotBlock}
    <div class="label">Locked Parameters</div>
    <pre>${prettyParams}</pre>
    ${
      isActionable
        ? `<form method="POST">
             <input type="hidden" name="csrf" value="${escapeHtml(csrfToken)}" />
             <input type="hidden" name="username" value="${escapeHtml(accountName)}" autocomplete="username" />
             <div class="label">Authenticator One-Time Code</div>
             <input
               class="totp-input"
               type="text"
               name="totp"
               inputmode="numeric"
               pattern="[0-9]{6}"
               maxlength="6"
               placeholder="000000"
               autocomplete="one-time-code"
               autofocus
             />
             <div class="actions">
               <button class="approve" type="submit" name="decision" value="approve">Approve</button>
               <button class="deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>
             </div>
           </form>`
        : intent.status === "executing" || intent.status === "completed"
          ? `<div class="info">This request has already been approved (<strong>${escapeHtml(intent.status)}</strong>). Duplicate submissions are blocked automatically.</div>`
          : `<div class="error">Intent is <strong>${escapeHtml(intent.status)}</strong> and can no longer be approved.</div>`
    }
    <div class="meta">Intent: ${escapeHtml(intent.id)} • SHA256: ${escapeHtml(intent.paramsSha256.slice(0, 16))}…</div>
  </main>
</body>
</html>`;
}

export function renderResultPage(title: string, detail: string, ok: boolean): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    body { background: #0b0f17; color: #e5e7eb; font-family: -apple-system, BlinkMacSystemFont, sans-serif; display: flex; justify-content: center; padding: 30px; }
    .box { max-width: 440px; width: 100%; background: #131a27; border: 1px solid ${ok ? "#059669" : "#dc2626"}; border-radius: 16px; padding: 24px; text-align: center; }
    h1 { color: ${ok ? "#34d399" : "#f87171"}; font-size: 22px; margin-top: 0; }
    p { color: #d1d5db; font-size: 14px; line-height: 1.5; }
  </style>
</head>
<body>
  <div class="box">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
  </div>
</body>
</html>`;
}
