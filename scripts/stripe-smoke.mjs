// Stripe TEST-MODE smoke test for kya-gate. Not run in CI and never run against live keys.
//
// It creates two test customers with real test charges, then drives the gate (using the real
// Stripe adapter) through the core scenarios and checks the results at Stripe.
//
//   STRIPE_SETUP_KEY=sk_test_...   creates fixtures (customers, PaymentIntents). Needs write access.
//   STRIPE_KEY=rk_test_...         the key the gate holds. Recommended restricted permissions:
//                                  Charges: Read, Refunds: Write, Customers: Write (for balance credits).
//                                  If omitted, STRIPE_SETUP_KEY is used for both.
//
//   STRIPE_SETUP_KEY=sk_test_... STRIPE_KEY=rk_test_... node --no-warnings scripts/stripe-smoke.mjs
import { openStore } from "../src/store.js";
import { createGate } from "../src/gate.js";
import { createStripeClient } from "../src/stripe.js";

const SETUP = process.env.STRIPE_SETUP_KEY;
// For the offline test only: point at a local fake Stripe. Never honored for non-loopback hosts.
const BASE = /^http:\/\/127\.0\.0\.1:\d+$/.test(process.env.STRIPE_API_BASE || "") ? process.env.STRIPE_API_BASE : "https://api.stripe.com";
const GATE_KEY = process.env.STRIPE_KEY || SETUP;
for (const k of [SETUP, GATE_KEY]) {
  if (!k || !/^(sk|rk)_test_/.test(k)) { console.error("Set STRIPE_SETUP_KEY (and optionally STRIPE_KEY) to TEST-mode keys (sk_test_/rk_test_)."); process.exit(2); }
}

async function stripe(method, path, form) {
  const body = form ? new URLSearchParams(flatten(form)).toString() : undefined;
  const res = await fetch(`${BASE}${path}`, { method, headers: { Authorization: `Bearer ${SETUP}`, ...(body ? { "Content-Type": "application/x-www-form-urlencoded" } : {}) }, body });
  const json = await res.json();
  if (!res.ok) throw new Error(`${method} ${path}: ${json.error?.message}`);
  return json;
}
function flatten(obj, prefix = "", out = {}) {
  for (const [k, v] of Object.entries(obj)) { const key = prefix ? `${prefix}[${k}]` : k; if (v && typeof v === "object") flatten(v, key, out); else out[key] = String(v); }
  return out;
}
async function chargeFor(customer, amount, pm = "pm_card_visa") {
  const pi = await stripe("POST", "/v1/payment_intents", { amount, currency: "usd", customer, payment_method: pm, confirm: true, automatic_payment_methods: { enabled: true, allow_redirects: "never" }, description: "kya-gate smoke" });
  return pi.latest_charge;
}

const results = [];
async function check(name, fn) {
  try { const note = await fn(); results.push(["PASS", name, note || ""]); }
  catch (e) { results.push(["FAIL", name, e.message]); }
}
const expectCode = async (p, code) => { try { await p; } catch (e) { if (e.code === code) return code; throw new Error(`expected ${code}, got ${e.code || e.message}`); } throw new Error(`expected ${code}, got success`); };

console.log("Creating test fixtures…");
const alice = await stripe("POST", "/v1/customers", { name: "kya smoke alice", metadata: { kya_smoke: "1" } });
const bob = await stripe("POST", "/v1/customers", { name: "kya smoke bob", metadata: { kya_smoke: "1" } });
const chA = await chargeFor(alice.id, 5000);
const chB = await chargeFor(bob.id, 9000);
const chDispute = await chargeFor(alice.id, 2000, "pm_card_createDispute");

const gate = createGate({ store: openStore(), processor: createStripeClient(GATE_KEY, { baseUrl: BASE }), secret: "smoke-secret-smoke-secret-smoke-secret", policy: { customer_30d_cap: 100000 } });
const { token } = gate.createGrant({ customer_id: alice.id, ticket_id: "SMOKE-1", agent_id: "smoke", currency: "usd", allowed_actions: ["refund", "credit"], max_per_action: 3000, max_total: 4500 });

await check("lookup own charge shows refundable balance", async () => { const c = await gate.lookupCharge(token, chA); if (c.refundable_now !== 5000) throw new Error(JSON.stringify(c)); return `${chA} refundable ${c.refundable_now}`; });
await check("lookup other customer's charge is hidden", () => expectCode(gate.lookupCharge(token, chB), "charge_not_found_for_customer"));
let first;
await check("in-policy refund executes at Stripe", async () => { first = await gate.requestRefund(token, { charge: chA, amount: 1000, reason: "smoke" }, "s1"); if (first.status !== "succeeded" || !/^re_/.test(first.processor_ref)) throw new Error(JSON.stringify(first)); return first.processor_ref; });
await check("refund carries kya metadata at Stripe", async () => { const r = await stripe("GET", `/v1/refunds/${first.processor_ref}`); if (r.metadata.kya_action_id !== first.id || r.metadata.ticket_id !== "SMOKE-1") throw new Error(JSON.stringify(r.metadata)); return "metadata ok"; });
await check("idempotent replay returns the same refund", async () => { const again = await gate.requestRefund(token, { charge: chA, amount: 1000, reason: "smoke" }, "s1"); if (again.processor_ref !== first.processor_ref) throw new Error("different refund"); const list = await stripe("GET", `/v1/refunds?charge=${chA}`); if (list.data.length !== 1) throw new Error(`${list.data.length} refunds at Stripe`); return "1 refund at Stripe"; });
await check("refund on another customer's charge is denied", () => expectCode(gate.requestRefund(token, { charge: chB, amount: 500 }, "s2"), "charge_not_owned_by_grant_customer"));
await check("per-action cap enforced", () => expectCode(gate.requestRefund(token, { charge: chA, amount: 3001 }, "s3"), "exceeds_per_action_cap"));
let credit;
await check("account credit executes as a customer balance transaction", async () => { credit = await gate.requestCredit(token, { amount: 1500, reason: "smoke goodwill" }, "s4"); if (credit.status !== "succeeded" || !/^cbtxn_/.test(credit.processor_ref)) throw new Error(JSON.stringify(credit)); return credit.processor_ref; });
await check("customer balance reflects the credit", async () => { const c = await stripe("GET", `/v1/customers/${alice.id}`); if (c.balance !== -1500) throw new Error(`balance ${c.balance}`); return "balance -1500"; });
await check("grant total shared across refunds and credits", () => expectCode(gate.requestRefund(token, { charge: chA, amount: 2001 }, "s5"), "exceeds_grant_total"));
await check("disputed charge is blocked (skipped if Stripe has not opened the dispute yet)", async () => {
  for (let i = 0; i < 10; i++) { const c = await stripe("GET", `/v1/charges/${chDispute}`); if (c.disputed) return expectCode(gate.requestRefund(token, { charge: chDispute, amount: 500 }, "s6"), "charge_disputed"); await new Promise((r) => setTimeout(r, 2000)); }
  return "SKIPPED: dispute not opened within 20s";
});
await check("reconcile has nothing left in unknown state", async () => { const r = await gate.reconcile(); if (r.length) throw new Error(JSON.stringify(r)); return "0 unknown"; });
await check("evidence chain verifies", async () => { const v = gate.verifyEvidence(); if (!v.ok) throw new Error(JSON.stringify(v)); return `${v.checked} entries`; });

console.log("");
for (const [s, n, note] of results) console.log(`${s}  ${n}${note ? `  (${note})` : ""}`);
console.log(`\nTest customers: ${alice.id}, ${bob.id} (metadata kya_smoke=1). Delete them from the test dashboard when done.`);
process.exit(results.some(([s]) => s === "FAIL") ? 1 : 0);
