// Payment-processor adapters. The gate needs:
//   getCharge(id)
//   createRefund({charge, amount, metadata}, idempotencyKey) / listRefunds(chargeId)
//   createCredit({customer, amount, currency, description, metadata}, idempotencyKey) / listCredits(customerId)
//
// createStripeClient talks to the real Stripe REST API (test or live key). It follows Stripe's
// documented API but has NOT been exercised against Stripe from the build environment (no network).
// Run scripts/stripe-smoke.mjs with an rk_test_ key before trusting it.
//
// Credits use Stripe customer balance transactions: a negative amount is a credit the customer
// can spend on future invoices. It moves no money today, but it is money the merchant gives up.
//
// createMockStripe is an in-memory processor with fault injection, used by tests and the demo.
import { createHmac, timingSafeEqual } from "node:crypto";

export class ProcessorTimeout extends Error {}

export function createStripeClient(secretKey, { baseUrl = "https://api.stripe.com", timeoutMs = 8000, apiVersion } = {}) {
  if (!/^(rk|sk)_(test|live)_/.test(secretKey || "")) throw new Error("A Stripe secret or restricted key is required");
  async function call(method, path, form, idempotencyKey) {
    const headers = { Authorization: `Bearer ${secretKey}` };
    if (apiVersion) headers["Stripe-Version"] = apiVersion;
    if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;
    let body;
    if (form) { headers["Content-Type"] = "application/x-www-form-urlencoded"; body = encodeForm(form); }
    let res;
    try {
      res = await fetch(baseUrl + path, { method, headers, body, signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      throw new ProcessorTimeout(`Stripe request did not complete: ${e.message}`);
    }
    const json = await res.json().catch(() => ({}));
    if (res.status >= 500 || res.status === 429) throw new ProcessorTimeout(`Stripe ${res.status}`);
    if (!res.ok) { const err = new Error(json?.error?.message || `Stripe ${res.status}`); err.processor = json?.error; err.status = res.status; throw err; }
    return json;
  }
  return {
    getCharge: (id) => call("GET", `/v1/charges/${encodeURIComponent(id)}`).catch((e) => { if (e.status === 404) return null; throw e; }),
    createRefund: ({ charge, amount, metadata }, key) => call("POST", "/v1/refunds", { charge, amount, metadata }, key),
    listRefunds: async (charge) => (await call("GET", `/v1/refunds?charge=${encodeURIComponent(charge)}&limit=100`)).data,
    createCredit: ({ customer, amount, currency, description, metadata }, key) =>
      call("POST", `/v1/customers/${encodeURIComponent(customer)}/balance_transactions`, { amount: -amount, currency, description, metadata }, key),
    listCredits: async (customer) => (await call("GET", `/v1/customers/${encodeURIComponent(customer)}/balance_transactions?limit=100`)).data,
  };
}

function encodeForm(obj, prefix = "", out = new URLSearchParams()) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}[${k}]` : k;
    if (v && typeof v === "object") encodeForm(v, key, out); else if (v != null) out.append(key, String(v));
  }
  return out.toString();
}

// Stripe webhook signatures: header "t=<unix>,v1=<hex hmac>[,v1=...]", HMAC-SHA256 over "<t>.<raw body>"
// with the endpoint's whsec_ secret. Rejects stale timestamps to limit replay.
export function verifyStripeSignature(rawBody, header, secret, { nowSeconds = Math.floor(Date.now() / 1000), toleranceSeconds = 300 } = {}) {
  if (!secret) throw new Error("webhook secret not configured");
  const parts = String(header || "").split(",").map((p) => p.split("=", 2));
  const t = Number(parts.find(([k]) => k === "t")?.[1]);
  const sigs = parts.filter(([k]) => k === "v1").map(([, v]) => v || "");
  if (!Number.isInteger(t) || !sigs.length) return false;
  if (Math.abs(nowSeconds - t) > toleranceSeconds) return false;
  const expected = Buffer.from(createHmac("sha256", secret).update(`${t}.${rawBody}`).digest("hex"));
  return sigs.some((s) => { const b = Buffer.from(s); return b.length === expected.length && timingSafeEqual(b, expected); });
}

export function signStripePayload(rawBody, secret, t = Math.floor(Date.now() / 1000)) {
  return `t=${t},v1=${createHmac("sha256", secret).update(`${t}.${rawBody}`).digest("hex")}`;
}

export function createMockStripe({ now = () => Date.now() } = {}) {
  const charges = new Map();
  const refunds = [];
  const credits = [];
  const idem = new Map();
  const faults = []; // queue of "timeout_before" | "timeout_after" | "error500"
  let seq = 0;
  const takeFault = () => faults.shift();
  const api = {
    calls: 0,
    refunds,
    credits,
    addCharge({ id, customer, amount, currency = "usd", ageDays = 1, disputed = false, status = "succeeded" }) {
      charges.set(id, { id, object: "charge", customer, amount, currency, amount_refunded: 0, disputed, status, paid: status === "succeeded", created: Math.floor((now() - ageDays * 86400000) / 1000) });
    },
    injectFault(kind) { faults.push(kind); },
    // Simulate an asynchronous refund failure reported later (e.g. card closed): returns the event payload.
    failRefund(refundId) {
      const r = refunds.find((x) => x.id === refundId);
      r.status = "failed";
      const c = charges.get(r.charge); c.amount_refunded -= r.amount;
      return { id: `evt_mock_${++seq}`, type: "charge.refund.updated", data: { object: { ...r } } };
    },
    async getCharge(id) { api.calls++; const c = charges.get(id); return c ? { ...c } : null; },
    async createRefund({ charge, amount, metadata }, key) {
      api.calls++;
      const fault = takeFault();
      if (fault === "timeout_before" || fault === "error500") throw new ProcessorTimeout(fault);
      if (key && idem.has(key)) return idem.get(key);
      const c = charges.get(charge);
      if (!c) { const e = new Error("No such charge"); e.status = 404; throw e; }
      if (amount > c.amount - c.amount_refunded) { const e = new Error("Refund exceeds charge"); e.status = 400; throw e; }
      c.amount_refunded += amount;
      const r = { id: `re_mock_${++seq}`, object: "refund", charge, amount, currency: c.currency, status: "succeeded", metadata: { ...metadata } };
      refunds.push(r);
      if (key) idem.set(key, r);
      if (fault === "timeout_after") throw new ProcessorTimeout("timeout after refund was created");
      return r;
    },
    async listRefunds(charge) { api.calls++; return refunds.filter((r) => r.charge === charge); },
    async createCredit({ customer, amount, currency, description, metadata }, key) {
      api.calls++;
      const fault = takeFault();
      if (fault === "timeout_before" || fault === "error500") throw new ProcessorTimeout(fault);
      if (key && idem.has(key)) return idem.get(key);
      const t = { id: `cbtxn_mock_${++seq}`, object: "customer_balance_transaction", customer, amount: -amount, currency, description, metadata: { ...metadata } };
      credits.push(t);
      if (key) idem.set(key, t);
      if (fault === "timeout_after") throw new ProcessorTimeout("timeout after credit was created");
      return t;
    },
    async listCredits(customer) { api.calls++; return credits.filter((t) => t.customer === customer); },
  };
  return api;
}
