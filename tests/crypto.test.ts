import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { decryptSecret, encryptSecret } from "../src/vaultd/crypto/envelope.js";
import {
  buildApplePasswordsOtpAuthUri,
  decodeBase32,
  encodeBase32,
  generateTotpCode,
  generateTotpSecretBase32,
  verifyTotpWithWindow,
} from "../src/vaultd/crypto/totp.js";

describe("AES-256-GCM envelope encryption", () => {
  const masterKey = randomBytes(32);

  it("encrypts and decrypts UTF-8 secrets bound to AAD context", () => {
    const blob = encryptSecret("privacy_api_key_abc", masterKey, "secret:privacy");
    expect(blob).not.toContain("privacy_api_key_abc");
    expect(decryptSecret(blob, masterKey, "secret:privacy")).toBe("privacy_api_key_abc");
  });

  it("fails closed when AAD context or ciphertext is tampered", () => {
    const blob = encryptSecret("top-secret", masterKey, "secret:a");
    expect(() => decryptSecret(blob, masterKey, "secret:b")).toThrow();
    const tampered = blob.slice(0, -4) + "AAAA";
    expect(() => decryptSecret(tampered, masterKey, "secret:a")).toThrow();
  });
});

describe("RFC 6238 TOTP & Apple Passwords URI", () => {
  // RFC 6238 / RFC 4226 standard 20-byte ASCII test seed "12345678901234567890"
  const rfcSeed = Buffer.from("12345678901234567890", "ascii");
  const rfcBase32 = encodeBase32(rfcSeed);

  it("round-trips Base32 without padding ambiguity", () => {
    expect(decodeBase32(rfcBase32).equals(rfcSeed)).toBe(true);
    const randomSeed = generateTotpSecretBase32();
    expect(decodeBase32(randomSeed).length).toBe(20);
  });

  it("matches RFC 6238 SHA-1 6-digit test vectors", () => {
    // At unix=59s (step 1), RFC 4226/6238 8-digit is 94287082 -> 6-digit is 287082
    expect(generateTotpCode(rfcBase32, 59_000)).toBe("287082");
    // At unix=1111111109s (step 37037036), 8-digit is 07081804 -> 6-digit is 081804
    expect(generateTotpCode(rfcBase32, 1_111_111_109_000)).toBe("081804");
  });

  it("accepts ±1 step drift and strictly rejects replay of consumed step", () => {
    const nowMs = 1_700_000_010_000; // step = 56666667
    const prevStepCode = generateTotpCode(rfcBase32, nowMs - 30_000);
    const currentCode = generateTotpCode(rfcBase32, nowMs);

    const first = verifyTotpWithWindow({
      secretBase32: rfcBase32,
      code: prevStepCode,
      nowMs,
      lastConsumedStep: null,
    });
    expect(first.valid).toBe(true);
    if (!first.valid) throw new Error("expected valid");

    // Replaying the exact same code in the same window MUST fail
    const replay = verifyTotpWithWindow({
      secretBase32: rfcBase32,
      code: prevStepCode,
      nowMs,
      lastConsumedStep: first.consumedStep,
    });
    expect(replay).toEqual({ valid: false, reason: "replay" });

    // Next step code succeeds
    const next = verifyTotpWithWindow({
      secretBase32: rfcBase32,
      code: currentCode,
      nowMs,
      lastConsumedStep: first.consumedStep,
    });
    expect(next.valid).toBe(true);
  });

  it("formats an Apple Passwords compatible otpauth:// URI", () => {
    const uri = buildApplePasswordsOtpAuthUri({
      accountName: "operator",
      issuer: "BastionOTP",
      secretBase32: rfcBase32,
    });
    expect(uri).toBe(
      `otpauth://totp/BastionOTP:operator?secret=${rfcBase32}&issuer=BastionOTP&algorithm=SHA1&digits=6&period=30`,
    );
  });
});
