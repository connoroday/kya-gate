// Exercises the REAL Stripe adapter and the smoke script against a local wire-format fake.
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { startFakeStripe } from "./fake-stripe-http.js";
import { createStripeClient, ProcessorTimeout } from "../src/stripe.js";

test("real adapter: form encoding, nested metadata, idempotency header, negative credit amount, 404 -> null", async (t) => {
  const fake = await startFakeStripe(); t.after(() => fake.server.close());
  const setup = async (path, form) => (await fetch(fake.url + path, { method: "POST", headers: { authorization: "Bearer sk_test_x", "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(form) })).json();
  const cus = await setup("/v1/customers", { name: "a" });
  const pi = await setup("/v1/payment_intents", { amount: "5000", currency: "usd", customer: cus.id, payment_method: "pm_card_visa", confirm: "true" });

  const s = createStripeClient("rk_test_gate", { baseUrl: fake.url });
  assert.equal(await s.getCharge("ch_missing"), null);
  const ch = await s.getCharge(pi.latest_charge);
  assert.equal(ch.customer, cus.id);

  const r = await s.createRefund({ charge: ch.id, amount: 1200, metadata: { kya_action_id: "kact_1", ticket_id: "T 1&x=2" } }, "kact_1");
  const sent = fake.log.find((l) => l.path === "/v1/refunds" && l.method === "POST");
  assert.equal(sent.idempotencyKey, "kact_1");
  assert.match(sent.raw, /metadata%5Bkya_action_id%5D=kact_1/);
  assert.equal(r.metadata.ticket_id, "T 1&x=2"); // special characters survive encoding
  assert.equal((await s.createRefund({ charge: ch.id, amount: 1200, metadata: {} }, "kact_1")).id, r.id); // idempotent
  assert.equal((await s.listRefunds(ch.id)).length, 1);

  await assert.rejects(s.createRefund({ charge: ch.id, amount: 999999, metadata: {} }, "k2"), (e) => e.status === 400 && /greater than/.test(e.message));
  const credit = await s.createCredit({ customer: cus.id, amount: 700, currency: "usd", description: "goodwill", metadata: { kya_action_id: "kact_2" } }, "kact_2");
  assert.equal(credit.amount, -700); // the adapter turns a positive credit into Stripe's negative balance amount
  assert.equal((await s.listCredits(cus.id))[0].metadata.kya_action_id, "kact_2");

  assert.throws(() => createStripeClient("pk_test_public"), /secret or restricted/);
  const dead = createStripeClient("rk_test_x", { baseUrl: "http://127.0.0.1:9", timeoutMs: 500 });
  await assert.rejects(dead.getCharge("ch_1"), (e) => e instanceof ProcessorTimeout);
});

test("smoke script passes end to end against the wire-format fake", { timeout: 20000 }, async (t) => {
  const fake = await startFakeStripe(); t.after(() => fake.server.close());
  const child = spawn(process.execPath, ["--no-warnings", new URL("../scripts/stripe-smoke.mjs", import.meta.url).pathname], {
    env: { ...process.env, STRIPE_SETUP_KEY: "sk_test_setup", STRIPE_KEY: "rk_test_gate", STRIPE_API_BASE: fake.url },
  });
  t.after(() => child.kill());
  let out = ""; child.stdout.on("data", (d) => (out += d)); child.stderr.on("data", (d) => (out += d));
  const code = await new Promise((ok) => child.on("close", ok));
  assert.equal(code, 0, out);
  assert.doesNotMatch(out, /FAIL/);
  assert.match(out, /PASS {2}disputed charge is blocked/);
});
