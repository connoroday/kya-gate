// kya-gate core: an enforcement point for agent-initiated refunds.
//
// The trust model in one paragraph: the merchant's backend holds the processor key and
// gives it ONLY to the gate. When a customer authenticates in a support conversation, the
// backend mints a short-lived *grant* bound to that customer, ticket and agent, with money
// caps. The agent only ever sees the grant token. Every refund goes through the gate, which
// checks the grant, looks up the real charge at the processor, enforces customer binding,
// refundable balance, windows and cumulative budgets, reserves the money atomically, calls
// the processor with an idempotency key, and records a hash-chained evidence trail.
// A prompt-injected agent can at worst refund *this* customer's own charges, up to the caps.

import { createHmac, createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { ProcessorTimeout } from "./stripe.js";

const DAY = 86400000;
const LIVE = ["reserved", "pending_approval", "succeeded", "unknown"]; // statuses that consume budget

export const DEFAULT_POLICY = Object.freeze({
  refund_window_days: 60,            // charge must be younger than this
  customer_30d_cap: 50000,           // minor units, all refunds to one customer across grants
  org_daily_cap: 500000,             // minor units, all agent refunds in a rolling 24h
  approval_ttl_ms: 15 * 60 * 1000,   // pending approvals expire and release budget
  max_grant_ttl_ms: 2 * 60 * 60 * 1000,
  block_disputed: true,
});

export class GateError extends Error {
  constructor(status, code, message, extra = {}) { super(message || code); this.status = status; this.code = code; Object.assign(this, extra); }
}

export function createGate({ store, processor, secret, policy = {}, clock = () => Date.now() }) {
  if (!secret || secret.length < 32) throw new Error("gate secret must be at least 32 characters");
  const P = { ...DEFAULT_POLICY, ...policy };
  const id = (p) => `${p}_${randomUUID().replace(/-/g, "").slice(0, 20)}`;

  // ---------- evidence: append-only, hash-chained ----------
  function record(type, ref, payload) {
    const prev = store.get("SELECT hash FROM evidence ORDER BY seq DESC LIMIT 1")?.hash || "genesis";
    const at = clock();
    const body = JSON.stringify(payload);
    const hash = sha256(`${prev}|${at}|${type}|${ref ?? ""}|${body}`);
    store.run("INSERT INTO evidence (at, type, ref, payload, prev_hash, hash) VALUES (?,?,?,?,?,?)", at, type, ref ?? null, body, prev, hash);
    return hash;
  }
  function verifyEvidence() {
    let prev = "genesis"; let n = 0;
    for (const r of store.all("SELECT * FROM evidence ORDER BY seq")) {
      const expect = sha256(`${prev}|${r.at}|${r.type}|${r.ref ?? ""}|${r.payload}`);
      if (r.prev_hash !== prev || r.hash !== expect) return { ok: false, broken_at_seq: r.seq, checked: n };
      prev = r.hash; n++;
    }
    return { ok: true, checked: n, head: prev };
  }

  // ---------- grants ----------
  function sign(grantId) { return createHmac("sha256", secret).update(grantId).digest("base64url"); }
  function tokenFor(grantId) { return `kyg_${grantId}.${sign(grantId)}`; }

  function createGrant(input) {
    const g = {
      customer_id: str(input.customer_id, "customer_id"),
      ticket_id: str(input.ticket_id, "ticket_id"),
      agent_id: str(input.agent_id, "agent_id"),
      currency: currency(input.currency),
      max_per_refund: minor(input.max_per_refund, "max_per_refund"),
      max_total: minor(input.max_total, "max_total"),
      approval_above: input.approval_above == null ? null : minor(input.approval_above, "approval_above", true),
    };
    if (g.max_per_refund > g.max_total) throw new GateError(400, "invalid_grant", "max_per_refund cannot exceed max_total");
    const ttl = input.ttl_ms == null ? 30 * 60 * 1000 : Number(input.ttl_ms);
    if (!Number.isSafeInteger(ttl) || ttl <= 0 || ttl > P.max_grant_ttl_ms) throw new GateError(400, "invalid_grant", `ttl_ms must be between 1 and ${P.max_grant_ttl_ms}`);
    const row = { id: id("grant"), ...g, expires_at: clock() + ttl, revoked_at: null, created_at: clock() };
    store.run(`INSERT INTO grants (id, customer_id, ticket_id, agent_id, currency, max_per_refund, max_total, approval_above, expires_at, revoked_at, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)`, row.id, row.customer_id, row.ticket_id, row.agent_id, row.currency, row.max_per_refund, row.max_total, row.approval_above, row.expires_at, null, row.created_at);
    record("grant.created", row.id, row);
    return { grant: publicGrant(row), token: tokenFor(row.id) };
  }

  function authenticate(token) {
    const m = /^kyg_(grant_[a-f0-9]{20})\.([A-Za-z0-9_-]+)$/.exec(token || "");
    if (!m) throw new GateError(401, "invalid_grant_token");
    const a = Buffer.from(sign(m[1])); const b = Buffer.from(m[2]);
    if (a.length !== b.length || !timingSafeEqual(a, b)) throw new GateError(401, "invalid_grant_token");
    const g = store.get("SELECT * FROM grants WHERE id = ?", m[1]);
    if (!g) throw new GateError(401, "invalid_grant_token");
    if (g.revoked_at) throw new GateError(403, "grant_revoked");
    if (clock() >= g.expires_at) throw new GateError(403, "grant_expired");
    return g;
  }

  function revokeGrant(grantId, reason = "revoked") {
    const g = store.get("SELECT * FROM grants WHERE id = ?", grantId);
    if (!g) throw new GateError(404, "grant_not_found");
    if (!g.revoked_at) { store.run("UPDATE grants SET revoked_at = ? WHERE id = ?", clock(), grantId); record("grant.revoked", grantId, { reason }); }
    return publicGrant(store.get("SELECT * FROM grants WHERE id = ?", grantId));
  }

  // ---------- budget helpers (must run inside a transaction) ----------
  // Pure read: a pending approval past its expiry no longer holds budget, even before
  // expireStaleApprovals has written the transition.
  function liveSum(where, ...params) {
    return store.get(`SELECT COALESCE(SUM(amount),0) AS s FROM refunds WHERE status IN (${LIVE.map(() => "?").join(",")})
      AND NOT (status = 'pending_approval' AND approval_expires_at <= ?) AND ${where}`, ...LIVE, clock(), ...params).s;
  }
  // Writes expiry transitions in their own transaction so a later failure cannot roll them back.
  function expireStaleApprovals() {
    store.tx(() => {
      for (const r of store.all("SELECT id FROM refunds WHERE status = 'pending_approval' AND approval_expires_at <= ?", clock())) {
        store.run("UPDATE refunds SET status = 'expired', updated_at = ? WHERE id = ?", clock(), r.id);
        record("refund.approval_expired", r.id, {});
      }
    });
  }

  // ---------- read-only charge view, scoped to the grant's customer ----------
  async function lookupCharge(token, chargeId) {
    const g = authenticate(token);
    const c = await processor.getCharge(str(chargeId, "charge"));
    // Same answer for "does not exist" and "belongs to someone else": no enumeration oracle.
    if (!c || c.customer !== g.customer_id) throw new GateError(404, "charge_not_found_for_customer");
    const inflight = liveSum("charge_id = ? AND status != 'succeeded'", c.id);
    return {
      id: c.id, amount: c.amount, currency: c.currency, created: c.created, disputed: !!c.disputed,
      refundable_now: Math.max(0, c.amount - c.amount_refunded - inflight),
    };
  }

  // ---------- the main path ----------
  async function requestRefund(token, input, idemKey) {
    const g = authenticate(token);
    expireStaleApprovals();
    const key = str(idemKey, "Idempotency-Key");
    if (key.length > 128) throw new GateError(400, "invalid_idempotency_key");
    const req = { charge: str(input.charge, "charge"), amount: minor(input.amount, "amount"), reason: input.reason == null ? null : String(input.reason).slice(0, 500) };
    const hash = sha256(JSON.stringify(req));

    const prior = store.get("SELECT * FROM refunds WHERE grant_id = ? AND idem_key = ?", g.id, key);
    if (prior) {
      if (prior.request_hash !== hash) throw new GateError(409, "idempotency_conflict", "This Idempotency-Key was used for a different refund");
      return view(prior, true);
    }

    const deny = (code, message) => {
      store.run("INSERT INTO denials (id, grant_id, charge_id, amount, reason, created_at) VALUES (?,?,?,?,?,?)", id("deny"), g.id, req.charge, req.amount, code, clock());
      record("refund.denied", g.id, { ...req, code, agent_id: g.agent_id, ticket_id: g.ticket_id });
      throw new GateError(403, code, message);
    };

    // Fetch the authoritative charge from the processor, outside the transaction.
    const c = await processor.getCharge(req.charge);
    if (!c || c.customer !== g.customer_id) deny("charge_not_owned_by_grant_customer", "The charge does not belong to the customer this conversation is authorized for");
    if (c.currency.toLowerCase() !== g.currency) deny("currency_mismatch");
    if (c.status !== "succeeded" || !c.paid) deny("charge_not_settled");
    if (P.block_disputed && c.disputed) deny("charge_disputed", "Refunding a disputed charge risks paying twice");
    if (clock() - c.created * 1000 > P.refund_window_days * DAY) deny("outside_refund_window");
    if (req.amount > g.max_per_refund) deny("exceeds_per_refund_cap");

    // Reserve atomically: re-read every cumulative counter and insert in one transaction.
    let row;
    try {
      row = store.tx(() => {
        const g2 = store.get("SELECT * FROM grants WHERE id = ?", g.id);
        if (g2.revoked_at || clock() >= g2.expires_at) throw new GateError(403, "grant_no_longer_valid");
        const onCharge = liveSum("charge_id = ? AND status != 'succeeded'", c.id);
        if (req.amount > c.amount - c.amount_refunded - onCharge) throw new GateError(403, "exceeds_refundable_balance");
        if (liveSum("grant_id = ?", g.id) + req.amount > g.max_total) throw new GateError(403, "exceeds_grant_total");
        if (liveSum("customer_id = ? AND created_at > ?", g.customer_id, clock() - 30 * DAY) + req.amount > P.customer_30d_cap) throw new GateError(403, "exceeds_customer_30d_cap");
        if (liveSum("created_at > ?", clock() - DAY) + req.amount > P.org_daily_cap) throw new GateError(403, "exceeds_org_daily_cap");
        const needsApproval = g.approval_above != null && req.amount > g.approval_above;
        const r = {
          id: id("kref"), grant_id: g.id, idem_key: key, request_hash: hash, charge_id: c.id, customer_id: g.customer_id,
          ticket_id: g.ticket_id, agent_id: g.agent_id, amount: req.amount, currency: g.currency, reason: req.reason,
          status: needsApproval ? "pending_approval" : "reserved", decision_reason: needsApproval ? "above_approval_threshold" : "within_grant",
          approval_expires_at: needsApproval ? clock() + P.approval_ttl_ms : null, created_at: clock(), updated_at: clock(),
        };
        store.run(`INSERT INTO refunds (id, grant_id, idem_key, request_hash, charge_id, customer_id, ticket_id, agent_id, amount, currency, reason, status, decision_reason, approval_expires_at, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.id, r.grant_id, r.idem_key, r.request_hash, r.charge_id, r.customer_id, r.ticket_id, r.agent_id, r.amount, r.currency, r.reason, r.status, r.decision_reason, r.approval_expires_at, r.created_at, r.updated_at);
        record(needsApproval ? "refund.escalated" : "refund.reserved", r.id, { ...r, charge_snapshot: { amount: c.amount, amount_refunded: c.amount_refunded, created: c.created } });
        return r;
      });
    } catch (e) {
      if (e instanceof GateError && e.status === 403) deny(e.code, e.message);
      throw e;
    }
    if (row.status === "pending_approval") return view(row);
    return view(await execute(row.id));
  }

  // Call the processor for a reserved refund. Never throws for processor ambiguity:
  // an unknown outcome stays 'unknown' (still counted against budgets) until reconciled.
  async function execute(refundId) {
    const r = store.get("SELECT * FROM refunds WHERE id = ?", refundId);
    try {
      const out = await processor.createRefund({ charge: r.charge_id, amount: r.amount, metadata: { kya_refund_id: r.id, ticket_id: r.ticket_id, agent_id: r.agent_id } }, r.id);
      return finalize(r.id, out.status === "failed" ? "failed" : "succeeded", out.id, out.status === "failed" ? "processor_failed" : null);
    } catch (e) {
      if (e instanceof ProcessorTimeout) return finalize(r.id, "unknown", null, "processor_outcome_unknown");
      return finalize(r.id, "failed", null, `processor_rejected: ${e.message}`.slice(0, 200));
    }
  }
  function finalize(refundId, status, stripeId, reason) {
    store.run("UPDATE refunds SET status = ?, stripe_refund_id = COALESCE(?, stripe_refund_id), decision_reason = COALESCE(?, decision_reason), updated_at = ? WHERE id = ?", status, stripeId, reason, clock(), refundId);
    record(`refund.${status}`, refundId, { stripe_refund_id: stripeId, reason });
    return store.get("SELECT * FROM refunds WHERE id = ?", refundId);
  }

  // Resolve 'unknown' outcomes: look for our refund at the processor by metadata; if it is
  // not there, retry with the same idempotency key (safe: the processor dedupes).
  async function reconcile() {
    const results = [];
    for (const r of store.all("SELECT * FROM refunds WHERE status = 'unknown'")) {
      try {
        const found = (await processor.listRefunds(r.charge_id)).find((x) => x.metadata?.kya_refund_id === r.id);
        results.push(found ? view(finalize(r.id, found.status === "failed" ? "failed" : "succeeded", found.id, "reconciled")) : view(await execute(r.id)));
      } catch (e) { results.push({ id: r.id, status: "unknown", error: e.message }); }
    }
    return results;
  }

  async function resolveApproval(refundId, approve, approver, note) {
    str(approver, "approver");
    expireStaleApprovals();
    const r = store.tx(() => {
      const cur = store.get("SELECT * FROM refunds WHERE id = ?", refundId);
      if (!cur) throw new GateError(404, "refund_not_found");
      if (cur.status !== "pending_approval") throw new GateError(409, "not_pending", `Refund is ${cur.status}`);
      const g = store.get("SELECT * FROM grants WHERE id = ?", cur.grant_id);
      if (approve && g.revoked_at) throw new GateError(409, "grant_revoked");
      const next = approve ? "reserved" : "rejected";
      store.run("UPDATE refunds SET status = ?, decision_reason = ?, updated_at = ? WHERE id = ?", next, approve ? "approved" : "rejected_by_approver", clock(), refundId);
      record(approve ? "refund.approved" : "refund.rejected", refundId, { approver, note: note ?? null });
      return { ...cur, status: next };
    });
    if (!approve) return view(store.get("SELECT * FROM refunds WHERE id = ?", refundId));
    // Re-check the live charge before money moves: it may have been refunded or disputed meanwhile.
    const c = await processor.getCharge(r.charge_id);
    const otherInflight = store.get(`SELECT COALESCE(SUM(amount),0) s FROM refunds WHERE charge_id = ? AND id != ? AND status IN ('reserved','unknown')`, r.charge_id, r.id).s;
    if (!c || (P.block_disputed && c.disputed) || r.amount > c.amount - c.amount_refunded - otherInflight) {
      return view(finalize(r.id, "failed", null, "charge_changed_before_execution"));
    }
    return view(await execute(r.id));
  }

  function getRefund(refundId, token) {
    expireStaleApprovals();
    const r = store.get("SELECT * FROM refunds WHERE id = ?", refundId);
    if (!r) throw new GateError(404, "refund_not_found");
    if (token) { const g = authenticate(token); if (g.id !== r.grant_id) throw new GateError(404, "refund_not_found"); }
    return view(r);
  }

  function summary() {
    return {
      refunds: store.all("SELECT status, COUNT(*) n, COALESCE(SUM(amount),0) amount FROM refunds GROUP BY status"),
      denials: store.all("SELECT reason, COUNT(*) n FROM denials GROUP BY reason ORDER BY n DESC"),
      evidence: verifyEvidence(),
    };
  }

  return { createGrant, revokeGrant, authenticate, lookupCharge, requestRefund, resolveApproval, reconcile, getRefund, verifyEvidence, summary, evidence: () => store.all("SELECT * FROM evidence ORDER BY seq"), policy: P };
}

function view(r, replay = false) {
  return {
    id: r.id, status: r.status, decision_reason: r.decision_reason, charge: r.charge_id, amount: r.amount, currency: r.currency,
    ticket_id: r.ticket_id, agent_id: r.agent_id, processor_refund_id: r.stripe_refund_id, approval_expires_at: r.approval_expires_at,
    ...(replay ? { idempotent_replay: true } : {}),
  };
}
function publicGrant(g) {
  const { id, customer_id, ticket_id, agent_id, currency, max_per_refund, max_total, approval_above, expires_at, revoked_at } = g;
  return { id, customer_id, ticket_id, agent_id, currency, max_per_refund, max_total, approval_above, expires_at, revoked_at };
}
function sha256(s) { return createHash("sha256").update(s).digest("hex"); }
function str(v, f) { if (typeof v !== "string" || !v.trim() || v.length > 200) throw new GateError(400, "invalid_field", `${f} must be a non-empty string`); return v.trim(); }
function minor(v, f, allowZero = false) {
  if (!Number.isSafeInteger(v) || v < (allowZero ? 0 : 1)) throw new GateError(400, "invalid_amount", `${f} must be a ${allowZero ? "non-negative" : "positive"} integer in minor units (e.g. cents)`);
  return v;
}
function currency(v) { const c = String(v || "").toLowerCase(); if (!/^[a-z]{3}$/.test(c)) throw new GateError(400, "invalid_currency"); return c; }
