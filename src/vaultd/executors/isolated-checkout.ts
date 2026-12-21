import { chromium } from "playwright";
import * as z from "zod";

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

export function parseUsdToCents(rawText: string): number {
  const match = rawText.replace(/,/g, "").match(/\$?\s*(\d+)\.(\d{2})\b/);
  if (!match) {
    throw new Error(`Unable to parse USD amount from '${rawText.trim()}'`);
  }
  const dollars = Number.parseInt(match[1]!, 10);
  const cents = Number.parseInt(match[2]!, 10);
  return dollars * 100 + cents;
}

export async function prepareIsolatedCheckout(params: {
  userDataDir: string;
  input: PrepareCheckoutInput;
}): Promise<{
  scrapedTotalCents: number;
  scrapedTotalRaw: string;
  finalUrl: string;
  screenshotBase64: string;
}> {
  const valid = PrepareCheckoutSchema.parse(params.input);
  const context = await chromium.launchPersistentContext(params.userDataDir, {
    headless: true,
    viewport: { width: 1280, height: 900 },
  });
  try {
    const page = context.pages()[0] ?? (await context.newPage());
    await page.goto(valid.checkoutUrl, { waitUntil: "domcontentloaded", timeout: 25_000 });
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
}): Promise<{
  finalTotalCents: number;
  confirmationText: string;
  receiptScreenshotBase64: string;
}> {
  const context = await chromium.launchPersistentContext(params.userDataDir, {
    headless: true,
    viewport: { width: 1280, height: 900 },
  });
  try {
    const page = context.pages()[0] ?? (await context.newPage());
    await page.goto(params.input.checkoutUrl, { waitUntil: "domcontentloaded", timeout: 25_000 });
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
