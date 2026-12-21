import { isIP } from "node:net";

export interface CheckoutHostPolicy {
  /** Merchant hostnames; an entry also covers its subdomains. Empty or omitted = no allowlist. */
  allowedHosts?: readonly string[];
  /**
   * When false, loopback, private, link-local and metadata destinations are refused. vaultd always
   * sets false; the executor default is true only so local mock-merchant tests can run.
   */
  allowPrivate?: boolean;
}

function stripBrackets(host: string): string {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function isPrivateIPv4(host: string): boolean {
  const [a, b] = host.split(".").map(Number) as [number, number];
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

function isPrivateIPv6(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "::" || h === "::1") return true;
  if (h.startsWith("::ffff:")) {
    const v4 = h.slice(7);
    return isIP(v4) === 4 ? isPrivateIPv4(v4) : true; // hex-form mapped addresses: refuse
  }
  return /^f[cd]/.test(h) || /^fe[89ab]/.test(h);
}

/** True for destinations a merchant checkout must never point at. Literal-address and name checks only; it does not resolve DNS. */
export function isPrivateCheckoutHost(hostname: string): boolean {
  const h = stripBrackets(hostname.toLowerCase()).replace(/\.$/, "");
  const kind = isIP(h);
  if (kind === 4) return isPrivateIPv4(h);
  if (kind === 6) return isPrivateIPv6(h);
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h.endsWith(".ts.net") ||
    !h.includes(".") // single-label names resolve via the vault's local search domains
  );
}

export function hostMatchesAllowlist(hostname: string, allowed: readonly string[]): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  return allowed.some((entry) => {
    const a = entry.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
    return a.length > 0 && (h === a || h.endsWith(`.${a}`));
  });
}

/** Throws unless `rawUrl` is acceptable under the policy. Messages never include page content. */
export function assertCheckoutUrlAllowed(rawUrl: string, policy: CheckoutHostPolicy | undefined, what: string): void {
  const url = new URL(rawUrl);
  const hostname = url.hostname;
  if (policy?.allowPrivate === false && isPrivateCheckoutHost(hostname)) {
    throw new Error(`${what} host '${hostname}' is a local or private destination and is not allowed`);
  }
  const allowed = policy?.allowedHosts ?? [];
  if (allowed.length > 0 && !hostMatchesAllowlist(hostname, allowed)) {
    throw new Error(`${what} host '${hostname}' is not in allowedCheckoutHosts`);
  }
}
