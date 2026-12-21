import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  executeIsolatedCheckout,
  parseUsdToCents,
  prepareIsolatedCheckout,
} from "../src/vaultd/executors/isolated-checkout.js";

describe("Two-Phase Playwright Isolated Checkout", () => {
  let server: Server;
  let baseUrl: string;
  let livePriceText = "$19.99";
  let ordersPlaced = 0;
  let profileDir: string;

  beforeAll(async () => {
    server = createServer((req, res) => {
      if (req.url === "/checkout" && req.method === "GET") {
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<!doctype html>
          <html><body>
            <h1>Order Review</h1>
            <div id="order-total">${livePriceText}</div>
            <form method="POST" action="/place-order">
              <button id="place-order" type="submit">Place Order</button>
            </form>
          </body></html>`);
        return;
      }
      if (req.url === "/place-order" && req.method === "POST") {
        ordersPlaced += 1;
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<!doctype html><html><body><div id="receipt">Order #100${ordersPlaced} Confirmed</div></body></html>`);
        return;
      }
      res.writeHead(404).end();
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("no address");
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(() => {
    server.close();
  });

  beforeEach(() => {
    livePriceText = "$19.99";
    ordersPlaced = 0;
    profileDir = mkdtempSync(join(tmpdir(), "bastion-pw-"));
  });

  afterEach(() => {
    rmSync(profileDir, { recursive: true, force: true });
  });

  it("parses USD currency strings strictly into integer cents", () => {
    expect(parseUsdToCents("Total: $1,234.56")).toBe(123_456);
    expect(parseUsdToCents("$19.99")).toBe(1999);
  });

  describe("parseUsdToCents hardening", () => {
    const accepted: Array<[string, number]> = [
      ["$20", 2000],
      ["$ 20", 2000],
      ["USD 1,234.56", 123_456],
      ["US$5.00", 500],
      ["20 USD", 2000],
      ["$0.00", 0],
      ["  Order total:\n  $19.99  ", 1999],
      ["$19.99 ($19.99)", 1999],
      ["$1,000", 100_000],
    ];
    for (const [raw, cents] of accepted) {
      it(`parses ${JSON.stringify(raw)} as ${cents} cents`, () => {
        expect(parseUsdToCents(raw)).toBe(cents);
      });
    }

    const rejected = [
      "Subtotal $10.00 Total $25.00",
      "$20.00 $15.00",
      "Was $50 now $20",
      "€20.00",
      "£20.00",
      "CA$20.00",
      "20.00 EUR",
      "$20.5",
      "$20.999",
      "$12,50",
      "$1 234.00",
      "$1'234.00",
      "$1.234,56",
      "$19 99",
      "1 234.00 USD",
      "$25.00 SGD",
      "Order 12345",
      "20.00",
      "",
    ];
    for (const raw of rejected) {
      it(`fails closed on ${JSON.stringify(raw)}`, () => {
        expect(() => parseUsdToCents(raw)).toThrow();
      });
    }

    it("does not echo page text in the error message", () => {
      expect(() => parseUsdToCents("SECRET-ACCOUNT-TEXT")).toThrow(/Unable to parse a USD amount/);
      try {
        parseUsdToCents("SECRET-ACCOUNT-TEXT");
      } catch (err) {
        expect((err as Error).message).not.toContain("SECRET-ACCOUNT-TEXT");
      }
    });
  });

  it("captures Phase 1 quote + screenshot without placing order, then completes Phase 2", async () => {
    const quote = await prepareIsolatedCheckout({
      userDataDir: profileDir,
      input: {
        checkoutUrl: `${baseUrl}/checkout`,
        totalSelector: "#order-total",
        submitSelector: "#place-order",
        maxExpectedCents: 2500,
      },
    });

    expect(ordersPlaced).toBe(0);
    expect(quote.scrapedTotalCents).toBe(1999);
    expect(quote.screenshotBase64.length).toBeGreaterThan(100);

    const receipt = await executeIsolatedCheckout({
      userDataDir: profileDir,
      approvedTotalCents: quote.scrapedTotalCents,
      input: {
        checkoutUrl: `${baseUrl}/checkout`,
        totalSelector: "#order-total",
        submitSelector: "#place-order",
        confirmationSelector: "#receipt",
      },
    });

    expect(ordersPlaced).toBe(1);
    expect(receipt.finalTotalCents).toBe(1999);
    expect(receipt.confirmationText).toContain("Order #1001 Confirmed");
  });

  it("aborts Phase 2 before clicking Place Order if live price drifted up by even $0.01", async () => {
    const quote = await prepareIsolatedCheckout({
      userDataDir: profileDir,
      input: {
        checkoutUrl: `${baseUrl}/checkout`,
        totalSelector: "#order-total",
        submitSelector: "#place-order",
        maxExpectedCents: 2500,
      },
    });
    expect(quote.scrapedTotalCents).toBe(1999);

    // Merchant hikes price by $0.01 while user was approving TOTP!
    livePriceText = "$20.00";

    await expect(
      executeIsolatedCheckout({
        userDataDir: profileDir,
        approvedTotalCents: quote.scrapedTotalCents,
        input: {
          checkoutUrl: `${baseUrl}/checkout`,
          totalSelector: "#order-total",
          submitSelector: "#place-order",
        },
      }),
    ).rejects.toThrow(/Price drift detected/);

    expect(ordersPlaced).toBe(0);
  });
});
