import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const PERIOD_SECONDS = 30;
const DIGITS = 6;

export function encodeBase32(bytes: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/=+$/g, "").replace(/[\s-]/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpSecretBase32(byteLength = 20): string {
  return encodeBase32(randomBytes(byteLength));
}

export function getTotpStep(nowMs: number): number {
  return Math.floor(nowMs / 1000 / PERIOD_SECONDS);
}

export function generateTotpForStep(secretBase32: string, step: number): string {
  const key = decodeBase32(secretBase32);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(step));
  const hmac = createHmac("sha1", key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  const otp = binary % 10 ** DIGITS;
  return otp.toString().padStart(DIGITS, "0");
}

export function generateTotpCode(secretBase32: string, nowMs = Date.now()): string {
  return generateTotpForStep(secretBase32, getTotpStep(nowMs));
}

export type TotpVerifyResult =
  | { valid: true; consumedStep: number }
  | { valid: false; reason: "malformed" | "invalid_code" | "replay" };

export function verifyTotpWithWindow(params: {
  secretBase32: string;
  code: string;
  nowMs?: number;
  lastConsumedStep: number | null;
  skewSteps?: number;
}): TotpVerifyResult {
  const normalized = params.code.trim().replace(/\s+/g, "");
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false, reason: "malformed" };
  }
  const nowStep = getTotpStep(params.nowMs ?? Date.now());
  const skew = params.skewSteps ?? 1;
  const candidateBuf = Buffer.from(normalized, "ascii");

  for (let delta = -skew; delta <= skew; delta++) {
    const step = nowStep + delta;
    const expected = Buffer.from(generateTotpForStep(params.secretBase32, step), "ascii");
    if (timingSafeEqual(candidateBuf, expected)) {
      if (params.lastConsumedStep !== null && step <= params.lastConsumedStep) {
        return { valid: false, reason: "replay" };
      }
      return { valid: true, consumedStep: step };
    }
  }
  return { valid: false, reason: "invalid_code" };
}

export function buildApplePasswordsOtpAuthUri(params: {
  accountName: string;
  issuer: string;
  secretBase32: string;
}): string {
  const label = `${encodeURIComponent(params.issuer)}:${encodeURIComponent(params.accountName)}`;
  const qs = new URLSearchParams({
    secret: params.secretBase32,
    issuer: params.issuer,
    algorithm: "SHA1",
    digits: "6",
    period: "30",
  });
  return `otpauth://totp/${label}?${qs.toString()}`;
}
