import { describe, expect, it } from "vitest";
import {
  assertCheckoutUrlAllowed,
  hostMatchesAllowlist,
  isPrivateCheckoutHost,
} from "../src/vaultd/executors/checkout-hosts.js";
import { executeIsolatedCheckout, prepareIsolatedCheckout } from "../src/vaultd/executors/isolated-checkout.js";
import { parsePolicyConfig } from "../src/vaultd/policy/policy.js";

describe("checkout host policy", () => {
  it("treats loopback, private, link-local, metadata, tailnet and bare names as private", () => {
    for (const h of [
      "localhost",
      "127.0.0.1",
      "127.9.9.9",
      "10.0.0.5",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.1.1",
      "169.254.169.254",
      "100.100.100.100",
      "0.0.0.0",
      "[::1]",
      "[fd00::1]",
      "[fe80::1]",
      "[::ffff:127.0.0.1]",
      "metadata.google.internal",
      "bastion.example.ts.net",
      "printer.local",
      "intranet",
    ]) {
      expect(isPrivateCheckoutHost(h), h).toBe(true);
    }
    for (const h of ["amazon.com", "www.digikey.com", "8.8.8.8", "172.32.0.1", "[2606:4700::1111]"]) {
      expect(isPrivateCheckoutHost(h), h).toBe(false);
    }
  });

  it("matches the allowlist on exact hosts and real subdomains only", () => {
    expect(hostMatchesAllowlist("amazon.com", ["amazon.com"])).toBe(true);
    expect(hostMatchesAllowlist("www.amazon.com", ["amazon.com"])).toBe(true);
    expect(hostMatchesAllowlist("WWW.Amazon.com.", ["amazon.com"])).toBe(true);
    expect(hostMatchesAllowlist("evilamazon.com", ["amazon.com"])).toBe(false);
    expect(hostMatchesAllowlist("amazon.com.evil.test", ["amazon.com"])).toBe(false);
    expect(hostMatchesAllowlist("shop.example.com", ["*.example.com"])).toBe(true);
  });

  it("fails closed on private hosts and off-allowlist hosts, without echoing paths or queries", () => {
    const strict = { allowedHosts: ["digikey.com"], allowPrivate: false };
    expect(() => assertCheckoutUrlAllowed("https://www.digikey.com/cart", strict, "Checkout URL")).not.toThrow();
    expect(() => assertCheckoutUrlAllowed("https://shop.example.net/cart?token=abc", strict, "Checkout URL")).toThrow(
      /not in allowedCheckoutHosts/,
    );
    expect(() => assertCheckoutUrlAllowed("http://169.254.169.254/latest/meta-data", { allowPrivate: false }, "Checkout URL")).toThrow(
      /local or private/,
    );
    try {
      assertCheckoutUrlAllowed("https://shop.example.net/cart?token=abc", strict, "Checkout URL");
    } catch (err) {
      expect((err as Error).message).not.toContain("token=abc");
    }
  });

  it("is permissive when no policy is given (executor default) so local mock merchants keep working", () => {
    expect(() => assertCheckoutUrlAllowed("http://127.0.0.1:9000/", undefined, "Checkout URL")).not.toThrow();
  });

  it("rejects a disallowed checkoutUrl in prepare and execute before any browser is launched", async () => {
    const hostPolicy = { allowedHosts: ["digikey.com"], allowPrivate: false };
    await expect(
      prepareIsolatedCheckout({
        userDataDir: "/nonexistent/profile",
        hostPolicy,
        input: {
          checkoutUrl: "http://127.0.0.1:8787/healthz",
          totalSelector: "#t",
          submitSelector: "#s",
          maxExpectedCents: 100,
        },
      }),
    ).rejects.toThrow(/local or private/);
    await expect(
      executeIsolatedCheckout({
        userDataDir: "/nonexistent/profile",
        hostPolicy,
        approvedTotalCents: 100,
        input: { checkoutUrl: "https://evil.example.org/", totalSelector: "#t", submitSelector: "#s" },
      }),
    ).rejects.toThrow(/not in allowedCheckoutHosts/);
  });

  it("defaults allowedCheckoutHosts to empty in the policy schema", () => {
    const base = { publicBaseUrl: "https://v.test", maxPerTransactionCents: 1, maxRolling24hCents: 1 };
    expect(parsePolicyConfig(base).allowedCheckoutHosts).toEqual([]);
    expect(parsePolicyConfig({ ...base, allowedCheckoutHosts: ["amazon.com"] }).allowedCheckoutHosts).toEqual(["amazon.com"]);
  });
});
