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
