import * as z from "zod";

export const VirtualCardInputSchema = z.object({
  merchantLabel: z.string().min(1).max(80),
  expectedDomain: z.string().min(3).max(120),
  maxAmountCents: z.number().int().positive(),
  memo: z.string().max(120).optional(),
});

export type VirtualCardInput = z.infer<typeof VirtualCardInputSchema>;

export async function mintSingleUseVirtualCard(params: {
  privacyApiKey: string;
  intentId: string;
  input: VirtualCardInput;
  apiBaseUrl?: string;
}): Promise<{
  agentResponse: {
    cardToken: string;
    pan: string;
    cvv: string;
    expMonth: string;
    expYear: string;
    lastFour: string;
    maxAmountCents: number;
    singleUse: true;
  };
  auditRecord: {
    cardToken: string;
    lastFour: string;
    merchantLabel: string;
    expectedDomain: string;
    maxAmountCents: number;
  };
}> {
  const valid = VirtualCardInputSchema.parse(params.input);
  const baseUrl = (params.apiBaseUrl ?? "https://api.privacy.com").replace(/\/+$/, "");
  const memo = `${valid.merchantLabel} (${valid.expectedDomain})${valid.memo ? ` - ${valid.memo}` : ""}`.slice(0, 120);

  const response = await fetch(`${baseUrl}/v1/cards`, {
    method: "POST",
    headers: {
      Authorization: `api-key ${params.privacyApiKey}`,
      "Content-Type": "application/json",
      "Idempotency-Key": params.intentId,
    },
    body: JSON.stringify({
      type: "SINGLE_USE",
      memo,
      spend_limit: valid.maxAmountCents,
      spend_limit_duration: "FOREVER",
      state: "OPEN",
    }),
    redirect: "manual",
    signal: AbortSignal.timeout(15_000),
  });

  if (!response.ok) {
    throw new Error(`Privacy.com card creation failed with HTTP ${response.status}`);
  }

  const data = (await response.json()) as {
    token: string;
    pan: string;
    cvv: string;
    exp_month: string;
    exp_year: string;
    last_four?: string;
  };

  const lastFour = data.last_four ?? data.pan.slice(-4);

  return {
    agentResponse: {
      cardToken: data.token,
      pan: data.pan,
      cvv: data.cvv,
      expMonth: data.exp_month,
      expYear: data.exp_year,
      lastFour,
      maxAmountCents: valid.maxAmountCents,
      singleUse: true,
    },
    auditRecord: {
      cardToken: data.token,
      lastFour,
      merchantLabel: valid.merchantLabel,
      expectedDomain: valid.expectedDomain,
      maxAmountCents: valid.maxAmountCents,
    },
  };
}
