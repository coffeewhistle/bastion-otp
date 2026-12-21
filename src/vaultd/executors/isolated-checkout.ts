import { chromium } from "playwright";
import * as z from "zod";
import { assertCheckoutUrlAllowed, type CheckoutHostPolicy } from "./checkout-hosts.js";

const HttpUrlSchema = z
  .string()
  .url()
  .refine((u) => {
    const proto = new URL(u).protocol;
    return proto === "https:" || proto === "http:";
  }, "Checkout URL must use http or https");

export const PrepareCheckoutSchema = z.object({
  checkoutUrl: HttpUrlSchema,
  totalSelector: z.string().min(1),
  submitSelector: z.string().min(1),
  maxExpectedCents: z.number().int().positive(),
  confirmationSelector: z.string().min(1).optional(),
});

export type PrepareCheckoutInput = z.infer<typeof PrepareCheckoutSchema>;

const NON_USD_MARKER = /[€£¥₹₩₽₺฿₫₪₱]|(?<![A-Za-z])(?:EUR|GBP|CAD|AUD|NZD|JPY|CNY|MXN|CHF|INR|BRL|HKD|SGD|TWD|KRW|ARS|CLP|COP|SEK|NOK|DKK)(?![A-Za-z])|\b(?!US\$)[A-Za-z]{1,2}\$/;
const AMOUNT = "(\\d{1,3}(?:,\\d{3})+|\\d+)(?:\\.(\\d+))?";
// An amount only counts when it is explicitly marked as dollars: "$20", "US$20", "USD 20" or "20 USD".
const USD_AMOUNT_RE = new RegExp(`(?:US\\$|(?<![A-Za-z])\\$|\\bUSD)\\s*${AMOUNT}|${AMOUNT}\\s*USD\\b`, "gi");

/**
 * Parses a USD amount into integer cents, failing closed on anything ambiguous:
 * non-USD currencies, amounts without a dollar marker, 1 or 3+ decimal places, and text that holds
 * more than one distinct dollar amount (e.g. "Subtotal $10.00 Total $25.00"), and amounts that run
 * into further digits ("$12,50", "$1 234.00", "$19 99"), which would otherwise be under-read.
 * The same amount repeated (e.g. a visible and a screen-reader copy) is accepted.
 */
export function parseUsdToCents(rawText: string): number {
  const text = rawText.replace(/\s+/g, " ").trim();
  if (NON_USD_MARKER.test(text)) {
    throw new Error("Checkout total is not in USD or uses an unrecognized currency marker");
  }
  const found = new Set<number>();
  for (const m of text.matchAll(USD_AMOUNT_RE)) {
    const whole = m[1] ?? m[3];
    const frac = m[1] !== undefined ? m[2] : m[4];
    if (whole === undefined) continue;
    const before = text.slice(0, m.index);
    const after = text.slice(m.index + m[0].length);
    if (/^[\s.,'’·]*\d/.test(after) || (/^\d/.test(m[0]) && /\d[\s.,'’·]*$/.test(before))) {
      throw new Error("Checkout total uses an ambiguous number format; refusing to guess");
    }
    if (frac !== undefined && frac.length !== 2) {
      throw new Error("Checkout total must have whole dollars or exactly two decimal places");
    }
    const dollars = Number.parseInt(whole.replace(/,/g, ""), 10);
    if (!Number.isSafeInteger(dollars) || dollars > 10_000_000) {
      throw new Error("Checkout total is out of range");
    }
    found.add(dollars * 100 + (frac === undefined ? 0 : Number.parseInt(frac, 10)));
  }
  if (found.size === 0) {
    throw new Error("Unable to parse a USD amount from the checkout total element");
  }
  if (found.size > 1) {
    throw new Error("Checkout total element contains multiple different dollar amounts; refusing to guess");
  }
  return [...found][0]!;
}

export async function prepareIsolatedCheckout(params: {
  userDataDir: string;
  input: PrepareCheckoutInput;
  hostPolicy?: CheckoutHostPolicy;
}): Promise<{
  scrapedTotalCents: number;
  scrapedTotalRaw: string;
  finalUrl: string;
  screenshotBase64: string;
}> {
  const valid = PrepareCheckoutSchema.parse(params.input);
  assertCheckoutUrlAllowed(valid.checkoutUrl, params.hostPolicy, "Checkout URL");
  const context = await chromium.launchPersistentContext(params.userDataDir, {
    headless: true,
    viewport: { width: 1280, height: 900 },
  });
  try {
    const page = context.pages()[0] ?? (await context.newPage());
    await page.goto(valid.checkoutUrl, { waitUntil: "domcontentloaded", timeout: 25_000 });
    assertCheckoutUrlAllowed(page.url(), params.hostPolicy, "Post-navigation page");
    const totalLocator = page.locator(valid.totalSelector).first();
    await totalLocator.waitFor({ state: "visible", timeout: 10_000 });
    await page.locator(valid.submitSelector).first().waitFor({ state: "visible", timeout: 10_000 });

    const rawText = (await totalLocator.textContent())?.trim() ?? "";
    const scrapedTotalCents = parseUsdToCents(rawText);
    if (scrapedTotalCents > valid.maxExpectedCents) {
      throw new Error(
        `Scraped checkout total (${scrapedTotalCents}c) exceeds requested ceiling (${valid.maxExpectedCents}c)`,
      );
    }

    const png = await page.screenshot({ fullPage: false });
    return {
      scrapedTotalCents,
      scrapedTotalRaw: rawText,
      finalUrl: page.url(),
      screenshotBase64: png.toString("base64"),
    };
  } finally {
    await context.close();
  }
}

export async function executeIsolatedCheckout(params: {
  userDataDir: string;
  approvedTotalCents: number;
  input: Omit<PrepareCheckoutInput, "maxExpectedCents">;
  hostPolicy?: CheckoutHostPolicy;
}): Promise<{
  finalTotalCents: number;
  confirmationText: string;
  receiptScreenshotBase64: string;
}> {
  assertCheckoutUrlAllowed(params.input.checkoutUrl, params.hostPolicy, "Checkout URL");
  const context = await chromium.launchPersistentContext(params.userDataDir, {
    headless: true,
    viewport: { width: 1280, height: 900 },
  });
  try {
    const page = context.pages()[0] ?? (await context.newPage());
    await page.goto(params.input.checkoutUrl, { waitUntil: "domcontentloaded", timeout: 25_000 });
    assertCheckoutUrlAllowed(page.url(), params.hostPolicy, "Post-navigation page");
    const totalLocator = page.locator(params.input.totalSelector).first();
    await totalLocator.waitFor({ state: "visible", timeout: 10_000 });

    const liveRaw = (await totalLocator.textContent())?.trim() ?? "";
    const liveCents = parseUsdToCents(liveRaw);
    if (liveCents > params.approvedTotalCents) {
      throw new Error(
        `Price drift detected: live total ${liveCents}c exceeds TOTP-approved total ${params.approvedTotalCents}c. Aborting order.`,
      );
    }

    await page.locator(params.input.submitSelector).first().click({ timeout: 10_000 });

    let confirmationText = "Submitted";
    if (params.input.confirmationSelector) {
      const conf = page.locator(params.input.confirmationSelector).first();
      await conf.waitFor({ state: "visible", timeout: 15_000 });
      confirmationText = (await conf.textContent())?.trim() ?? confirmationText;
    } else {
      await page.waitForLoadState("domcontentloaded", { timeout: 15_000 });
      confirmationText = await page.title();
    }

    const receiptPng = await page.screenshot({ fullPage: false });
    return {
      finalTotalCents: liveCents,
      confirmationText,
      receiptScreenshotBase64: receiptPng.toString("base64"),
    };
  } finally {
    await context.close();
  }
}
