export type ExecutorKind = "virtual_card" | "isolated_checkout" | "secret_http";

export type IntentStatus =
  | "prepared"
  | "pending"
  | "executing"
  | "completed"
  | "failed"
  | "denied"
  | "expired"
  | "locked"
  | "cancelled";

export interface StoredIntent {
  id: string;
  approvalToken: string;
  executor: ExecutorKind;
  summary: string;
  paramsJson: string;
  paramsSha256: string;
  maxAmountCents: number;
  status: IntentStatus;
  failedAttempts: number;
  previewScreenshotBase64: string | null;
  resultJson: string | null;
  errorText: string | null;
  createdAtMs: number;
  expiresAtMs: number;
  resolvedAtMs: number | null;
}

export interface SecretMetadata {
  alias: string;
  allowedHosts: string[];
  updatedAtMs: number;
}
