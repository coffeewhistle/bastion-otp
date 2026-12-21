import { describe, expect, it } from "vitest";
import { canonicalizeJson, sha256Hex } from "../src/shared/canonical.js";
import { redactSecrets } from "../src/shared/redact.js";

describe("canonicalizeJson", () => {
  it("produces identical JSON and SHA-256 hash regardless of object key insertion order", () => {
    const a = { merchant: "Amazon", amountCents: 2499, meta: { b: 2, a: 1 } };
    const b = { meta: { a: 1, b: 2 }, amountCents: 2499, merchant: "Amazon" };
    expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
    expect(sha256Hex(canonicalizeJson(a))).toBe(sha256Hex(canonicalizeJson(b)));
  });
});

describe("redactSecrets", () => {
  it("scrubs raw secret values and URL-encoded variants from strings", () => {
    const secret = "sk_live_superSecretToken123!@#";
    const encoded = encodeURIComponent(secret);
    const input = `Header: Bearer ${secret}, echoed=${encoded}`;
    const scrubbed = redactSecrets(input, [secret, ""]);
    expect(scrubbed).not.toContain(secret);
    expect(scrubbed).not.toContain(encoded);
    expect(scrubbed).toContain("[REDACTED]");
  });
});
