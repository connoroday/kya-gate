// Payment-processor adapters. The gate only needs three operations:
//   getCharge(id), createRefund({charge, amount, metadata}, idempotencyKey), listRefunds(chargeId)
//
// createStripeClient talks to the real Stripe REST API (test or live key). It is written
// against Stripe's documented API but has NOT been exercised against Stripe from this
// environment (no network). Run it with an rk_test_ key before trusting it.
//
// createMockStripe is an in-memory processor with fault injection, used by tests and the demo.

export class ProcessorTimeout extends Error {}

export function createStripeClient(secretKey, { baseUrl = "https://api.stripe.com", timeoutMs = 8000 } = {}) {
  if (!/^(rk|sk)_(test|live)_/.test(secretKey || "")) throw new Error("A Stripe secret or restricted key is required");
  async function call(method, path, form, idempotencyKey) {
    const headers = { Authorization: `Bearer ${secretKey}` };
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
    if (res.status >= 500) throw new ProcessorTimeout(`Stripe ${res.status}`);
    if (!res.ok) { const err = new Error(json?.error?.message || `Stripe ${res.status}`); err.processor = json?.error; err.status = res.status; throw err; }
    return json;
  }
  return {
    getCharge: (id) => call("GET", `/v1/charges/${encodeURIComponent(id)}`).catch((e) => { if (e.status === 404) return null; throw e; }),
    createRefund: ({ charge, amount, metadata }, key) => call("POST", "/v1/refunds", { charge, amount, metadata }, key),
    listRefunds: async (charge) => (await call("GET", `/v1/refunds?charge=${encodeURIComponent(charge)}&limit=100`)).data,
  };
}

function encodeForm(obj, prefix = "", out = new URLSearchParams()) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}[${k}]` : k;
    if (v && typeof v === "object") encodeForm(v, key, out); else if (v != null) out.append(key, String(v));
  }
  return out.toString();
}

export function createMockStripe({ now = () => Date.now() } = {}) {
  const charges = new Map();
  const refunds = [];
  const idem = new Map();
  const faults = []; // queue of "timeout_before" | "timeout_after" | "error500"
  let seq = 0;
  const api = {
    calls: 0,
    addCharge({ id, customer, amount, currency = "usd", ageDays = 1, disputed = false, status = "succeeded" }) {
      charges.set(id, { id, object: "charge", customer, amount, currency, amount_refunded: 0, disputed, status, paid: status === "succeeded", created: Math.floor((now() - ageDays * 86400000) / 1000) });
    },
    injectFault(kind) { faults.push(kind); },
    refunds,
    async getCharge(id) { api.calls++; const c = charges.get(id); return c ? { ...c } : null; },
    async createRefund({ charge, amount, metadata }, key) {
      api.calls++;
      const fault = faults.shift();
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
  };
  return api;
}
