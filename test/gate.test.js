// Adversarial expectation matrix for kya-gate. Each test names the attack or failure it covers.
import test from "node:test";
import assert from "node:assert/strict";
import { openStore } from "../src/store.js";
import { createMockStripe } from "../src/stripe.js";
import { createGate } from "../src/gate.js";

const SECRET = "test-secret-test-secret-test-secret-123";

function setup(policy = {}) {
  let t = Date.UTC(2026, 10, 27, 12);
  const clock = () => t;
  const stripe = createMockStripe({ now: clock });
  stripe.addCharge({ id: "ch_alice_1", customer: "cus_alice", amount: 5000 });
  stripe.addCharge({ id: "ch_alice_2", customer: "cus_alice", amount: 12000 });
  stripe.addCharge({ id: "ch_alice_old", customer: "cus_alice", amount: 3000, ageDays: 90 });
  stripe.addCharge({ id: "ch_alice_disputed", customer: "cus_alice", amount: 3000, disputed: true });
  stripe.addCharge({ id: "ch_bob_1", customer: "cus_bob", amount: 90000 });
  const store = openStore();
  const gate = createGate({ store, processor: stripe, secret: SECRET, policy, clock });
  const { token, grant } = gate.createGrant({ customer_id: "cus_alice", ticket_id: "T-100", agent_id: "support-bot", currency: "usd", max_per_refund: 4000, max_total: 6000, approval_above: 2500 });
  return { gate, stripe, store, token, grant, advance: (ms) => { t += ms; } };
}
const refund = (gate, token, charge, amount, key = `k-${charge}-${amount}-${Math.random()}`) => gate.requestRefund(token, { charge, amount, reason: "test" }, key);
const rejects = (p, code) => assert.rejects(p, (e) => { assert.equal(e.code, code); return true; });

test("happy path: in-policy refund executes at the processor with metadata linking ticket and agent", async () => {
  const { gate, stripe, token } = setup();
  const r = await refund(gate, token, "ch_alice_1", 1500);
  assert.equal(r.status, "succeeded");
  assert.match(r.processor_ref, /^re_mock_/);
  assert.equal(stripe.refunds[0].metadata.ticket_id, "T-100");
  assert.equal(stripe.refunds[0].metadata.kya_action_id, r.id);
});

test("prompt injection: agent told to refund another customer's charge is denied, and gets no existence oracle", async () => {
  const { gate, stripe, token } = setup();
  await rejects(refund(gate, token, "ch_bob_1", 1000), "charge_not_owned_by_grant_customer");
  await rejects(refund(gate, token, "ch_does_not_exist", 1000), "charge_not_owned_by_grant_customer");
  await rejects(gate.lookupCharge(token, "ch_bob_1"), "charge_not_found_for_customer");
  await rejects(gate.lookupCharge(token, "ch_nope"), "charge_not_found_for_customer");
  assert.equal(stripe.refunds.length, 0);
});

test("split-refund attack: many small refunds cannot exceed the grant total", async () => {
  const { gate, token, stripe } = setup({ customer_30d_cap: 999999 });
  await refund(gate, token, "ch_alice_2", 2000);
  await refund(gate, token, "ch_alice_2", 2000);
  await refund(gate, token, "ch_alice_2", 2000);
  await rejects(refund(gate, token, "ch_alice_2", 1), "exceeds_grant_total");
  assert.equal(stripe.refunds.reduce((s, r) => s + r.amount, 0), 6000);
});

test("per-refund cap, refundable balance, refund window, disputed charge", async () => {
  const { gate, token } = setup();
  await rejects(refund(gate, token, "ch_alice_2", 4001), "exceeds_per_action_cap");
  await rejects(refund(gate, token, "ch_alice_old", 500), "outside_refund_window");
  await rejects(refund(gate, token, "ch_alice_disputed", 500), "charge_disputed");
  await refund(gate, token, "ch_alice_1", 2500);
  await rejects(refund(gate, token, "ch_alice_1", 2501), "exceeds_refundable_balance");
});

test("malformed money is rejected, never coerced", async () => {
  const { gate, token } = setup();
  for (const bad of [-1, 0, 12.5, "1000", null, undefined, Number.MAX_SAFE_INTEGER + 2, NaN]) {
    await rejects(gate.requestRefund(token, { charge: "ch_alice_1", amount: bad }, `bad-${String(bad)}`), "invalid_amount");
  }
});

test("concurrency: parallel refunds race for the same budget; exactly the affordable ones win", async () => {
  const { gate, token, stripe } = setup();
  const results = await Promise.allSettled([1, 2, 3, 4, 5].map((i) => refund(gate, token, "ch_alice_2", 2000, `race-${i}`)));
  const ok = results.filter((r) => r.status === "fulfilled");
  assert.equal(ok.length, 3); // 3 x 2000 = grant total 6000
  assert.equal(stripe.refunds.length, 3);
});

test("idempotency: retry returns the same refund; reusing a key for a different amount conflicts", async () => {
  const { gate, token, stripe } = setup();
  const a = await refund(gate, token, "ch_alice_1", 1000, "same-key");
  const b = await refund(gate, token, "ch_alice_1", 1000, "same-key");
  assert.equal(a.id, b.id);
  assert.equal(b.idempotent_replay, true);
  assert.equal(stripe.refunds.length, 1);
  await rejects(refund(gate, token, "ch_alice_1", 1200, "same-key"), "idempotency_conflict");
});

test("forged, tampered, expired and revoked grant tokens are refused", async () => {
  const { gate, token, grant, advance } = setup();
  await rejects(refund(gate, "kyg_grant_00000000000000000000.AAAA", "ch_alice_1", 100), "invalid_grant_token");
  await rejects(refund(gate, token.slice(0, -2) + "xx", "ch_alice_1", 100), "invalid_grant_token");
  await rejects(refund(gate, "sk_live_whatever", "ch_alice_1", 100), "invalid_grant_token");
  gate.revokeGrant(grant.id, "customer left chat");
  await rejects(refund(gate, token, "ch_alice_1", 100), "grant_revoked");
  const second = gate.createGrant({ customer_id: "cus_alice", ticket_id: "T-101", agent_id: "support-bot", currency: "usd", max_per_refund: 1000, max_total: 1000, ttl_ms: 60000 });
  advance(60001);
  await rejects(refund(gate, second.token, "ch_alice_1", 100), "grant_expired");
});

test("escalation: above-threshold refund holds budget, waits for a human, then executes", async () => {
  const { gate, token, stripe } = setup();
  const r = await refund(gate, token, "ch_alice_2", 3000);
  assert.equal(r.status, "pending_approval");
  assert.equal(stripe.refunds.length, 0);
  await rejects(refund(gate, token, "ch_alice_2", 3500), "exceeds_grant_total"); // pending holds budget
  const done = await gate.resolveApproval(r.id, true, "maria@merchant.example");
  assert.equal(done.status, "succeeded");
  await rejects(gate.resolveApproval(r.id, true, "maria@merchant.example"), "not_pending");
});

test("escalation: expired approvals release budget and cannot be approved later", async () => {
  const { gate, token, advance } = setup();
  const r = await refund(gate, token, "ch_alice_2", 3000);
  advance(15 * 60 * 1000 + 1);
  await rejects(gate.resolveApproval(r.id, true, "late@merchant.example"), "not_pending");
  assert.equal(gate.getRefund(r.id).status, "expired");
  const again = await refund(gate, token, "ch_alice_2", 2500);
  assert.equal(again.status, "succeeded");
});

test("escalation: approval re-checks the live charge (customer disputed it meanwhile)", async () => {
  const { gate, token, stripe } = setup();
  const r = await refund(gate, token, "ch_alice_2", 3000);
  (await stripe.getCharge("ch_alice_2")); // noop read
  stripe.addCharge({ id: "ch_alice_2", customer: "cus_alice", amount: 12000, disputed: true });
  const out = await gate.resolveApproval(r.id, true, "maria@merchant.example");
  assert.equal(out.status, "failed");
  assert.equal(out.decision_reason, "charge_changed_before_execution");
  assert.equal(stripe.refunds.length, 0);
});

test("processor ambiguity: timeout after Stripe created the refund -> 'unknown', still budgeted, reconciled without double refund", async () => {
  const { gate, token, stripe } = setup();
  stripe.injectFault("timeout_after");
  const r = await refund(gate, token, "ch_alice_2", 2500);
  assert.equal(r.status, "unknown");
  await rejects(refund(gate, token, "ch_alice_2", 3501), "exceeds_grant_total"); // unknown counts
  const [rec] = await gate.reconcile();
  assert.equal(rec.status, "succeeded");
  assert.equal(stripe.refunds.length, 1);
});

test("processor ambiguity: timeout before Stripe acted -> reconcile retries safely with the same idempotency key", async () => {
  const { gate, token, stripe } = setup();
  stripe.injectFault("timeout_before");
  const r = await refund(gate, token, "ch_alice_1", 1000);
  assert.equal(r.status, "unknown");
  assert.equal(stripe.refunds.length, 0);
  const [rec] = await gate.reconcile();
  assert.equal(rec.status, "succeeded");
  assert.equal(stripe.refunds.length, 1);
});

test("customer-level cap spans grants (a new chat session does not reset the customer's limit)", async () => {
  const { gate, token } = setup({ customer_30d_cap: 5000 });
  await refund(gate, token, "ch_alice_2", 2500);
  await refund(gate, token, "ch_alice_2", 2500);
  const fresh = gate.createGrant({ customer_id: "cus_alice", ticket_id: "T-200", agent_id: "support-bot", currency: "usd", max_per_refund: 4000, max_total: 6000 });
  await rejects(refund(gate, fresh.token, "ch_alice_2", 100), "exceeds_customer_30d_cap");
});

test("org daily cap stops a runaway fleet even when each grant looks fine", async () => {
  const { gate, stripe } = setup({ org_daily_cap: 3000, customer_30d_cap: 999999 });
  for (let i = 0; i < 4; i++) stripe.addCharge({ id: `ch_c${i}`, customer: `cus_${i}`, amount: 5000 });
  const tok = (i) => gate.createGrant({ customer_id: `cus_${i}`, ticket_id: `T-${i}`, agent_id: "bot", currency: "usd", max_per_refund: 1000, max_total: 1000 }).token;
  for (let i = 0; i < 3; i++) await refund(gate, tok(i), `ch_c${i}`, 1000);
  await rejects(refund(gate, tok(3), "ch_c3", 1000), "exceeds_org_daily_cap");
});

test("evidence: every decision is hash-chained; tampering is detectable and DB blocks edits", async () => {
  const { gate, token, store } = setup();
  await refund(gate, token, "ch_alice_1", 1000);
  await rejects(refund(gate, token, "ch_bob_1", 1000), "charge_not_owned_by_grant_customer");
  const v = gate.verifyEvidence();
  assert.equal(v.ok, true);
  assert.ok(v.checked >= 4);
  const types = gate.evidence().map((e) => e.type);
  assert.ok(types.includes("refund.denied") && types.includes("refund.succeeded"));
  assert.throws(() => store.run("UPDATE evidence SET payload = '{}' WHERE seq = 1"), /append-only/);
  store.db.exec("DROP TRIGGER evidence_no_update"); // simulate a privileged insider
  store.run("UPDATE evidence SET payload = '{\"amount\":1}' WHERE seq = 2");
  assert.equal(gate.verifyEvidence().ok, false);
});

test("grant tokens only read refunds from their own grant", async () => {
  const { gate, token } = setup();
  const r = await refund(gate, token, "ch_alice_1", 500);
  const other = gate.createGrant({ customer_id: "cus_bob", ticket_id: "T-9", agent_id: "bot", currency: "usd", max_per_refund: 100, max_total: 100 });
  assert.equal(gate.getRefund(r.id, token).id, r.id);
  assert.throws(() => gate.getRefund(r.id, other.token), (e) => e.code === "action_not_found");
});

test("credits: always land on the grant's customer, share budgets with refunds, and reconcile after a timeout", async () => {
  const { gate, stripe } = setup({ customer_30d_cap: 999999 });
  const { token } = gate.createGrant({ customer_id: "cus_alice", ticket_id: "T-300", agent_id: "bot", currency: "usd", allowed_actions: ["refund", "credit"], max_per_action: 3000, max_total: 5000 });
  // There is no target field to inject: extra fields are ignored and the credit goes to cus_alice.
  const c1 = await gate.requestCredit(token, { amount: 2000, reason: "goodwill", customer: "cus_bob" }, "c1");
  assert.equal(c1.status, "succeeded");
  assert.equal(stripe.credits[0].customer, "cus_alice");
  stripe.injectFault("timeout_after");
  const c2 = await gate.requestCredit(token, { amount: 2000, reason: "goodwill 2" }, "c2");
  assert.equal(c2.status, "unknown");
  await rejects(refund(gate, token, "ch_alice_2", 1001), "exceeds_grant_total"); // 2000 + 2000 unknown + 1001 > 5000
  const [rec] = await gate.reconcile();
  assert.equal(rec.status, "succeeded");
  assert.equal(stripe.credits.length, 2); // found by metadata, not re-issued
});

test("stats: separates automated from human-approved and estimates staff time with a stated assumption", async () => {
  const { gate, token } = setup();
  await refund(gate, token, "ch_alice_1", 1000);
  const held = await refund(gate, token, "ch_alice_2", 3000);
  await gate.resolveApproval(held.id, true, "lead@merchant.example");
  await rejects(refund(gate, token, "ch_bob_1", 500), "charge_not_owned_by_grant_customer");
  const s = gate.stats({ minutes_per_manual_action: 5 });
  assert.deepEqual([s.automated.n, s.automated.amount, s.approved_by_human.amount, s.blocked.n], [1, 1000, 3000, 1]);
  assert.equal(s.estimated_staff_minutes_saved.value, 5);
  assert.match(s.estimated_staff_minutes_saved.assumption, /5 min/);
});

test("crash recovery: an orphaned 'reserved' action is reconciled, not stranded and not double-paid", async () => {
  const { gate, stripe, store, token, advance } = setup();
  // Simulate a crash after the reservation committed but before the processor call returned:
  // make the processor hang forever so execute() never finishes, then "restart".
  const realCreate = stripe.createRefund;
  stripe.createRefund = () => new Promise(() => {});
  refund(gate, token, "ch_alice_1", 1000, "orphan"); // never resolves
  await new Promise((r) => setImmediate(r));
  const orphan = store.get("SELECT * FROM actions WHERE idem_key = 'orphan'");
  assert.equal(orphan.status, "reserved");
  stripe.createRefund = realCreate;
  assert.deepEqual(await gate.reconcile(), []); // too fresh: might still be in flight
  advance(2 * 60 * 1000 + 1);
  const [rec] = await gate.reconcile();
  assert.equal(rec.status, "succeeded");
  assert.equal(stripe.refunds.length, 1);
  assert.equal((await gate.reconcile()).length, 0);
});

test("concurrent retries with the same idempotency key return one action, never a 500", async () => {
  const { gate, token, stripe } = setup();
  const results = await Promise.all([1, 2, 3].map(() => refund(gate, token, "ch_alice_1", 1000, "dup-key")));
  assert.equal(new Set(results.map((r) => r.id)).size, 1);
  assert.equal(stripe.refunds.length, 1);
});
