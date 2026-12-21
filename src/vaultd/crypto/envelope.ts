import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

const IV_BYTES = 12;
const TAG_BYTES = 16;

export function encryptSecret(plaintext: string, masterKey: Buffer, aadContext: string): string {
  if (masterKey.length !== 32) {
    throw new Error("AES-256-GCM master key must be exactly 32 bytes");
  }
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", masterKey, iv);
  cipher.setAAD(Buffer.from(aadContext, "utf8"));
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString("base64");
}

export function decryptSecret(encodedBlob: string, masterKey: Buffer, aadContext: string): string {
  if (masterKey.length !== 32) {
    throw new Error("AES-256-GCM master key must be exactly 32 bytes");
  }
  const raw = Buffer.from(encodedBlob, "base64");
  if (raw.length < IV_BYTES + TAG_BYTES) {
    throw new Error("Malformed encrypted blob");
  }
  const iv = raw.subarray(0, IV_BYTES);
  const tag = raw.subarray(IV_BYTES, IV_BYTES + TAG_BYTES);
  const ciphertext = raw.subarray(IV_BYTES + TAG_BYTES);

  const decipher = createDecipheriv("aes-256-gcm", masterKey, iv);
  decipher.setAAD(Buffer.from(aadContext, "utf8"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}
