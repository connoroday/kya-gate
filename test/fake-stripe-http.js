// A small HTTP fake of the Stripe endpoints kya-gate uses, speaking Stripe's wire format:
// form-encoded bodies with bracketed nested keys, Bearer auth, Idempotency-Key, JSON responses,
// Stripe-style error objects. It exists so the REAL adapter (createStripeClient) and the smoke
// script are exercised end to end without network access. It is not a full Stripe emulator.
import { createServer } from "node:http";

function parseForm(text) {
  const out = {};
  for (const [k, v] of new URLSearchParams(text)) {
    const parts = k.split(/\[|\]\[|\]/).filter(Boolean);
    let o = out;
    parts.forEach((p, i) => { if (i === parts.length - 1) o[p] = v; else o = o[p] ||= {}; });
  }
  return out;
}

export function startFakeStripe() {
  let n = 0;
  const id = (p) => `${p}_fake${(++n).toString().padStart(6, "0")}`;
  const customers = new Map(), charges = new Map(), refunds = [], txns = [], idem = new Map();
  const log = [];
  const err = (status, message) => [status, { error: { type: "invalid_request_error", message } }];

  function route(method, path, query, body, headers) {
    if (!/^Bearer (sk|rk)_test_/.test(headers.authorization || "")) return err(401, "Invalid API Key provided");
    const key = headers["idempotency-key"];
    if (method === "POST" && key && idem.has(key)) return [200, idem.get(key)];
    let m, out;
    if (method === "POST" && path === "/v1/customers") { out = { id: id("cus"), object: "customer", balance: 0, name: body.name, metadata: body.metadata || {} }; customers.set(out.id, out); }
    else if (method === "GET" && (m = /^\/v1\/customers\/([\w]+)$/.exec(path))) { out = customers.get(m[1]); if (!out) return err(404, "No such customer"); }
    else if (method === "POST" && path === "/v1/payment_intents") {
      if (body.confirm !== "true") return err(400, "fake requires confirm=true");
      const ch = { id: id("ch"), object: "charge", amount: Number(body.amount), amount_refunded: 0, currency: body.currency, customer: body.customer, status: "succeeded", paid: true, disputed: body.payment_method === "pm_card_createDispute", created: Math.floor(Date.now() / 1000) };
      charges.set(ch.id, ch);
      out = { id: id("pi"), object: "payment_intent", status: "succeeded", latest_charge: ch.id };
    }
    else if (method === "GET" && (m = /^\/v1\/charges\/([\w]+)$/.exec(path))) { out = charges.get(m[1]); if (!out) return err(404, "No such charge"); }
    else if (method === "POST" && path === "/v1/refunds") {
      const ch = charges.get(body.charge); const amount = Number(body.amount);
      if (!ch) return err(404, "No such charge");
      if (!Number.isInteger(amount) || amount <= 0) return err(400, "Invalid amount");
      if (amount > ch.amount - ch.amount_refunded) return err(400, "Refund amount is greater than unrefunded amount on charge");
      ch.amount_refunded += amount;
      out = { id: id("re"), object: "refund", charge: ch.id, amount, currency: ch.currency, status: "succeeded", metadata: body.metadata || {} };
      refunds.push(out);
    }
    else if (method === "GET" && path === "/v1/refunds") out = { object: "list", data: refunds.filter((r) => r.charge === query.get("charge")) };
    else if (method === "GET" && (m = /^\/v1\/refunds\/([\w]+)$/.exec(path))) { out = refunds.find((r) => r.id === m[1]); if (!out) return err(404, "No such refund"); }
    else if (m = /^\/v1\/customers\/([\w]+)\/balance_transactions$/.exec(path)) {
      const c = customers.get(m[1]); if (!c) return err(404, "No such customer");
      if (method === "GET") out = { object: "list", data: txns.filter((t) => t.customer === c.id) };
      else {
        const amount = Number(body.amount);
        if (!Number.isInteger(amount) || amount === 0) return err(400, "Invalid amount");
        c.balance += amount;
        out = { id: id("cbtxn"), object: "customer_balance_transaction", customer: c.id, amount, currency: body.currency, description: body.description, ending_balance: c.balance, metadata: body.metadata || {} };
        txns.push(out);
      }
    }
    else return err(404, `Unrecognized request URL (${method}: ${path})`);
    if (method === "POST" && key) idem.set(key, out);
    return [200, out];
  }

  const server = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString();
    const url = new URL(req.url, "http://x");
    if (req.method === "POST" && raw && req.headers["content-type"] !== "application/x-www-form-urlencoded") { res.writeHead(400); res.end("{}"); return; }
    log.push({ method: req.method, path: url.pathname, raw, idempotencyKey: req.headers["idempotency-key"] || null });
    const [status, body] = route(req.method, url.pathname, url.searchParams, parseForm(raw), req.headers);
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  });
  return new Promise((ok) => server.listen(0, "127.0.0.1", () => ok({ server, url: `http://127.0.0.1:${server.address().port}`, log, refunds, txns })));
}
