export function redactSecrets(text: string, secrets: readonly string[]): string {
  let output = text;
  for (const raw of secrets) {
    if (!raw || raw.length < 4) continue;
    const variants = new Set([
      raw,
      encodeURIComponent(raw),
      Buffer.from(raw, "utf8").toString("base64"),
    ]);
    for (const variant of variants) {
      if (variant.length >= 4 && output.includes(variant)) {
        output = output.split(variant).join("[REDACTED]");
      }
    }
  }
  return output;
}
