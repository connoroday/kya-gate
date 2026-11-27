// kya-gate core: an enforcement point for money-out actions taken by AI agents.
//
// Trust model: the merchant's backend gives the processor key ONLY to the gate. When a
// customer authenticates in a support conversation, the backend mints a short-lived *grant*
// bound to that customer, ticket and agent, listing the allowed actions and money caps. The
// agent only ever holds the grant token. Every action goes through the gate, which checks the
// grant, verifies the real charge at the processor (for refunds), enforces cumulative budgets
// shared across action kinds, reserves money atomically, calls the processor with an
// idempotency key, and records a hash-chained evidence trail. A prompt-injected agent can at
// worst move money to *this* customer, up to the caps.
//
// Action kinds: "refund" (against one of the customer's charges) and "credit" (customer
// balance credit usable on future invoices).

import { createHmac, createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { ProcessorTimeout } from "./stripe.js";

const DAY = 86400000;
export const KINDS = Object.freeze(["refund", "credit"]);
const LIVE = ["reserved", "pending_approval", "succeeded", "unknown"]; // statuses that consume budget

export const DEFAULT_POLICY = Object.freeze({
  refund_window_days: 60,            // charge must be younger than this
  customer_30d_cap: 50000,           // minor units, all actions to one customer across grants
  org_daily_cap: 500000,             // minor units, all agent actions in a rolling 24h
  approval_ttl_ms: 15 * 60 * 1000,   // pending approvals expire and release budget
  max_grant_ttl_ms: 2 * 60 * 60 * 1000,
  block_disputed: true,
  stale_reservation_ms: 2 * 60 * 1000, // a 'reserved' action this old was orphaned (e.g. crash before the processor call)
});

export class GateError extends Error {
  constructor(status, code, message, extra = {}) { super(message || code); this.status = status; this.code = code; Object.assign(this, extra); }
}

export function createGate({ store, processor, secret, policy = {}, clock = () => Date.now(), notify = null }) {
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
  const sign = (grantId) => createHmac("sha256", secret).update(grantId).digest("base64url");
  const tokenFor = (grantId) => `kyg_${grantId}.${sign(grantId)}`;

  function createGrant(input = {}) {
    const actions = input.allowed_actions == null ? ["refund"] : input.allowed_actions;
    if (!Array.isArray(actions) || !actions.length || actions.some((a) => !KINDS.includes(a))) throw new GateError(400, "invalid_grant", `allowed_actions must be a non-empty subset of ${KINDS.join(", ")}`);
    const g = {
      customer_id: str(input.customer_id, "customer_id"),
      ticket_id: str(input.ticket_id, "ticket_id"),
      agent_id: str(input.agent_id, "agent_id"),
      currency: currency(input.currency),
      allowed_actions: JSON.stringify([...new Set(actions)]),
      max_per_action: minor(input.max_per_action ?? input.max_per_refund, "max_per_action"),
      max_total: minor(input.max_total, "max_total"),
      approval_above: input.approval_above == null ? null : minor(input.approval_above, "approval_above", true),
    };
    if (g.max_per_action > g.max_total) throw new GateError(400, "invalid_grant", "max_per_action cannot exceed max_total");
    const ttl = input.ttl_ms == null ? 30 * 60 * 1000 : Number(input.ttl_ms);
    if (!Number.isSafeInteger(ttl) || ttl <= 0 || ttl > P.max_grant_ttl_ms) throw new GateError(400, "invalid_grant", `ttl_ms must be between 1 and ${P.max_grant_ttl_ms}`);
    const row = { id: id("grant"), ...g, expires_at: clock() + ttl, revoked_at: null, created_at: clock() };
    store.tx(() => {
      store.run(`INSERT INTO grants (id, customer_id, ticket_id, agent_id, currency, allowed_actions, max_per_action, max_total, approval_above, expires_at, revoked_at, created_at)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`, row.id, row.customer_id, row.ticket_id, row.agent_id, row.currency, row.allowed_actions, row.max_per_action, row.max_total, row.approval_above, row.expires_at, null, row.created_at);
      record("grant.created", row.id, publicGrant(row));
    });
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
    if (!g.revoked_at) store.tx(() => { store.run("UPDATE grants SET revoked_at = ? WHERE id = ?", clock(), grantId); record("grant.revoked", grantId, { reason }); });
    return publicGrant(store.get("SELECT * FROM grants WHERE id = ?", grantId));
  }

  // ---------- budget helpers ----------
  // Pure read: a pending approval past its expiry no longer holds budget, even before
  // expireStaleApprovals has written the transition.
  function liveSum(where, ...params) {
    return store.get(`SELECT COALESCE(SUM(amount),0) AS s FROM actions WHERE status IN (${LIVE.map(() => "?").join(",")})
      AND NOT (status = 'pending_approval' AND approval_expires_at <= ?) AND ${where}`, ...LIVE, clock(), ...params).s;
  }
  // Writes expiry transitions in their own transaction so a later failure cannot roll them back.
  function expireStaleApprovals() {
    store.tx(() => {
      for (const r of store.all("SELECT id FROM actions WHERE status = 'pending_approval' AND approval_expires_at <= ?", clock())) {
        store.run("UPDATE actions SET status = 'expired', updated_at = ? WHERE id = ?", clock(), r.id);
        record("action.approval_expired", r.id, {});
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

  // ---------- checks ----------
  // Checks that need the processor. Returns { charge } or { code, message }.
  async function precheck(g, req) {
    if (!JSON.parse(g.allowed_actions).includes(req.kind)) return { code: "action_not_allowed_by_grant", message: `This grant does not allow ${req.kind}s` };
    let charge = null;
    if (req.kind === "refund") {
      charge = await processor.getCharge(req.charge);
      if (!charge || charge.customer !== g.customer_id) return { code: "charge_not_owned_by_grant_customer", message: "The charge does not belong to the customer this conversation is authorized for" };
      if (String(charge.currency).toLowerCase() !== g.currency) return { code: "currency_mismatch" };
      if (charge.status !== "succeeded" || !charge.paid) return { code: "charge_not_settled" };
      if (P.block_disputed && charge.disputed) return { code: "charge_disputed", message: "Refunding a disputed charge risks paying twice" };
      if (clock() - charge.created * 1000 > P.refund_window_days * DAY) return { code: "outside_refund_window" };
    }
    if (req.amount > g.max_per_action) return { code: "exceeds_per_action_cap" };
    return { charge };
  }
  // Cumulative checks; reads only. Call inside the reserving transaction.
  function limitCheck(g, req, charge) {
    const g2 = store.get("SELECT * FROM grants WHERE id = ?", g.id);
    if (g2.revoked_at || clock() >= g2.expires_at) return "grant_no_longer_valid";
    if (req.kind === "refund") {
      const onCharge = liveSum("charge_id = ? AND status != 'succeeded'", charge.id);
      if (req.amount > charge.amount - charge.amount_refunded - onCharge) return "exceeds_refundable_balance";
    }
    if (liveSum("grant_id = ?", g.id) + req.amount > g.max_total) return "exceeds_grant_total";
    if (liveSum("customer_id = ? AND created_at > ?", g.customer_id, clock() - 30 * DAY) + req.amount > P.customer_30d_cap) return "exceeds_customer_30d_cap";
    if (liveSum("created_at > ?", clock() - DAY) + req.amount > P.org_daily_cap) return "exceeds_org_daily_cap";
    return null;
  }

  function parseRequest(kind, input = {}) {
    if (!KINDS.includes(kind)) throw new GateError(400, "unknown_action_kind");
    const req = { kind, amount: minor(input.amount, "amount"), reason: input.reason == null ? null : String(input.reason).slice(0, 500) };
    if (kind === "refund") req.charge = str(input.charge, "charge");
    return req;
  }

  // ---------- shadow mode: evaluate without reserving or executing ----------
  async function evaluateAction(kind, token, input) {
    const g = authenticate(token);
    expireStaleApprovals();
    const req = parseRequest(kind, input);
    const pre = await precheck(g, req);
    const code = pre.code || limitCheck(g, req, pre.charge);
    const needsApproval = g.approval_above != null && req.amount > g.approval_above;
    const decision = code ? "would_deny" : needsApproval ? "would_escalate" : "would_allow";
    const reason = code || (needsApproval ? "above_approval_threshold" : "within_grant");
    store.tx(() => {
      store.run("INSERT INTO dry_runs (id, grant_id, kind, charge_id, amount, decision, reason, created_at) VALUES (?,?,?,?,?,?,?,?)", id("dry"), g.id, kind, req.charge ?? null, req.amount, decision, reason, clock());
      record(`dry_run.${decision}`, g.id, { ...req, reason, agent_id: g.agent_id, ticket_id: g.ticket_id });
    });
    return { dry_run: true, kind, decision, reason, amount: req.amount, charge: req.charge ?? null };
  }

  // ---------- the main path ----------
  async function requestAction(kind, token, input, idemKey) {
    const g = authenticate(token);
    expireStaleApprovals();
    const key = str(idemKey, "Idempotency-Key");
    if (key.length > 128) throw new GateError(400, "invalid_idempotency_key");
    const req = parseRequest(kind, input);
    const hash = sha256(JSON.stringify(req));

    const prior = store.get("SELECT * FROM actions WHERE grant_id = ? AND idem_key = ?", g.id, key);
    if (prior) {
      if (prior.request_hash !== hash) throw new GateError(409, "idempotency_conflict", "This Idempotency-Key was used for a different action");
      return view(prior, true);
    }

    const deny = (code, message) => {
      store.tx(() => {
        store.run("INSERT INTO denials (id, grant_id, kind, charge_id, amount, reason, created_at) VALUES (?,?,?,?,?,?,?)", id("deny"), g.id, kind, req.charge ?? null, req.amount, code, clock());
        record(`${kind}.denied`, g.id, { ...req, code, agent_id: g.agent_id, ticket_id: g.ticket_id });
      });
      throw new GateError(403, code, message);
    };

    const pre = await precheck(g, req);
    if (pre.code) deny(pre.code, pre.message);
    const c = pre.charge;

    // Reserve atomically: re-read every cumulative counter and insert in one transaction.
    let row;
    try {
      row = store.tx(() => {
        const code = limitCheck(g, req, c);
        if (code) throw new GateError(403, code);
        const needsApproval = g.approval_above != null && req.amount > g.approval_above;
        const r = {
          id: id("kact"), kind, grant_id: g.id, idem_key: key, request_hash: hash, charge_id: req.charge ?? null, customer_id: g.customer_id,
          ticket_id: g.ticket_id, agent_id: g.agent_id, amount: req.amount, currency: g.currency, reason: req.reason,
          status: needsApproval ? "pending_approval" : "reserved", decision_reason: needsApproval ? "above_approval_threshold" : "within_grant",
          approval_expires_at: needsApproval ? clock() + P.approval_ttl_ms : null, created_at: clock(), updated_at: clock(),
        };
        store.run(`INSERT INTO actions (id, kind, grant_id, idem_key, request_hash, charge_id, customer_id, ticket_id, agent_id, amount, currency, reason, status, decision_reason, approval_expires_at, created_at, updated_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.id, r.kind, r.grant_id, r.idem_key, r.request_hash, r.charge_id, r.customer_id, r.ticket_id, r.agent_id, r.amount, r.currency, r.reason, r.status, r.decision_reason, r.approval_expires_at, r.created_at, r.updated_at);
        record(needsApproval ? `${kind}.escalated` : `${kind}.reserved`, r.id, { ...r, charge_snapshot: c ? { amount: c.amount, amount_refunded: c.amount_refunded, created: c.created } : null });
        return r;
      });
    } catch (e) {
      if (e instanceof GateError && e.status === 403) deny(e.code, e.message);
      // A concurrent retry with the same key won the insert: answer as a replay, never a 500.
      if (/UNIQUE constraint failed: actions\.grant_id, actions\.idem_key/.test(String(e.message))) {
        const winner = store.get("SELECT * FROM actions WHERE grant_id = ? AND idem_key = ?", g.id, key);
        if (winner.request_hash !== hash) throw new GateError(409, "idempotency_conflict", "This Idempotency-Key was used for a different action");
        return view(winner, true);
      }
      throw e;
    }
    if (row.status === "pending_approval") {
      if (notify) Promise.resolve().then(() => notify({ type: "approval_needed", action: view(row) })).catch((err) => {
        store.tx(() => record("notify.failed", row.id, { error: String(err?.message || err).slice(0, 200) }));
      });
      return view(row);
    }
    return view(await execute(row.id));
  }

  // Call the processor for a reserved action. Never throws for processor ambiguity:
  // an unknown outcome stays 'unknown' (still counted against budgets) until reconciled.
  async function execute(actionId) {
    const r = store.get("SELECT * FROM actions WHERE id = ?", actionId);
    const metadata = { kya_action_id: r.id, ticket_id: r.ticket_id, agent_id: r.agent_id };
    try {
      const out = r.kind === "refund"
        ? await processor.createRefund({ charge: r.charge_id, amount: r.amount, metadata }, r.id)
        : await processor.createCredit({ customer: r.customer_id, amount: r.amount, currency: r.currency, description: (r.reason || "Support credit").slice(0, 300), metadata }, r.id);
      const failed = out.status === "failed" || out.status === "canceled";
      return finalize(r.id, failed ? "failed" : "succeeded", out.id, failed ? "processor_failed" : null);
    } catch (e) {
      if (e instanceof ProcessorTimeout) return finalize(r.id, "unknown", null, "processor_outcome_unknown");
      return finalize(r.id, "failed", null, `processor_rejected: ${e.message}`.slice(0, 200));
    }
  }
  function finalize(actionId, status, processorRef, reason, extra = {}) {
    return store.tx(() => {
      store.run("UPDATE actions SET status = ?, processor_ref = COALESCE(?, processor_ref), decision_reason = COALESCE(?, decision_reason), updated_at = ? WHERE id = ?", status, processorRef, reason, clock(), actionId);
      const r = store.get("SELECT kind FROM actions WHERE id = ?", actionId);
      record(`${r.kind}.${status}`, actionId, { processor_ref: processorRef, reason, ...extra });
      return store.get("SELECT * FROM actions WHERE id = ?", actionId);
    });
  }

  // Resolve 'unknown' outcomes: look for our action at the processor by metadata; if it is
  // not there, retry with the same idempotency key (safe: the processor dedupes).
  // Also picks up orphaned 'reserved' actions (process died before or during the processor call):
  // they are treated exactly like 'unknown', so a crash can neither strand budget nor double-pay.
  async function reconcile() {
    const results = [];
    const rows = store.all("SELECT * FROM actions WHERE status = 'unknown' OR (status = 'reserved' AND updated_at <= ?)", clock() - P.stale_reservation_ms);
    for (const r of rows) {
      try {
        const list = r.kind === "refund" ? await processor.listRefunds(r.charge_id) : await processor.listCredits(r.customer_id);
        const found = list.find((x) => x.metadata?.kya_action_id === r.id);
        const failed = found && (found.status === "failed" || found.status === "canceled");
        results.push(found ? view(finalize(r.id, failed ? "failed" : "succeeded", found.id, "reconciled")) : view(await execute(r.id)));
      } catch (e) { results.push({ id: r.id, status: "unknown", error: e.message }); }
    }
    return results;
  }

  // ---------- processor events (already signature-verified by the caller) ----------
  function handleProcessorEvent(event) {
    if (!event?.id || !event?.type) throw new GateError(400, "invalid_event");
    if (store.get("SELECT id FROM processor_events WHERE id = ?", event.id)) return { handled: false, duplicate: true };
    const obj = event.data?.object || {};
    let result = { handled: false };
    store.tx(() => {
      store.run("INSERT INTO processor_events (id, type, received_at) VALUES (?,?,?)", event.id, event.type, clock());
      if (obj.object === "refund" && obj.metadata?.kya_action_id) {
        const a = store.get("SELECT * FROM actions WHERE id = ? AND kind = 'refund'", obj.metadata.kya_action_id);
        if (!a) { record("event.unmatched", event.id, { type: event.type, refund: obj.id }); return; }
        if ((obj.status === "failed" || obj.status === "canceled") && ["succeeded", "unknown", "reserved"].includes(a.status)) {
          // Async failure: the money did not leave. Release the budget and say so in the evidence.
          finalize(a.id, "failed", obj.id, `processor_${obj.status}_async`, { event_id: event.id, failure_reason: obj.failure_reason ?? null });
          result = { handled: true, action: a.id, status: "failed" };
        } else if (obj.status === "succeeded" && ["unknown", "reserved"].includes(a.status)) {
          finalize(a.id, "succeeded", obj.id, "confirmed_by_event", { event_id: event.id });
          result = { handled: true, action: a.id, status: "succeeded" };
        } else {
          record("event.noted", a.id, { event_id: event.id, type: event.type, processor_status: obj.status });
          result = { handled: true, action: a.id, status: a.status };
        }
      } else if (event.type === "charge.dispute.created" && obj.charge) {
        const related = store.all("SELECT id FROM actions WHERE charge_id = ?", obj.charge).map((r) => r.id);
        record("charge.disputed", obj.charge, { event_id: event.id, dispute: obj.id, related_actions: related });
        result = { handled: true, related_actions: related };
      } else {
        record("event.ignored", event.id, { type: event.type });
      }
    });
    return result;
  }

  // ---------- approvals ----------
  async function resolveApproval(actionId, approve, approver, note) {
    str(approver, "approver");
    expireStaleApprovals();
    const r = store.tx(() => {
      const cur = store.get("SELECT * FROM actions WHERE id = ?", actionId);
      if (!cur) throw new GateError(404, "action_not_found");
      if (cur.status !== "pending_approval") throw new GateError(409, "not_pending", `Action is ${cur.status}`);
      const g = store.get("SELECT * FROM grants WHERE id = ?", cur.grant_id);
      if (approve && g.revoked_at) throw new GateError(409, "grant_revoked");
      const next = approve ? "reserved" : "rejected";
      store.run("UPDATE actions SET status = ?, decision_reason = ?, resolved_by = ?, resolved_at = ?, updated_at = ? WHERE id = ?", next, approve ? "approved" : "rejected_by_approver", approver, clock(), clock(), actionId);
      record(approve ? `${cur.kind}.approved` : `${cur.kind}.rejected`, actionId, { approver, note: note ?? null });
      return { ...cur, status: next };
    });
    if (!approve) return view(store.get("SELECT * FROM actions WHERE id = ?", actionId));
    if (r.kind === "refund") {
      // Re-check the live charge before money moves: it may have been refunded or disputed meanwhile.
      const c = await processor.getCharge(r.charge_id);
      const otherInflight = store.get(`SELECT COALESCE(SUM(amount),0) s FROM actions WHERE charge_id = ? AND id != ? AND status IN ('reserved','unknown')`, r.charge_id, r.id).s;
      if (!c || (P.block_disputed && c.disputed) || r.amount > c.amount - c.amount_refunded - otherInflight) {
        return view(finalize(r.id, "failed", null, "charge_changed_before_execution"));
      }
    }
    return view(await execute(r.id));
  }

  function listActions({ status, limit = 50 } = {}) {
    expireStaleApprovals();
    const n = Math.min(Math.max(Number(limit) || 50, 1), 200);
    const rows = status
      ? store.all("SELECT a.*, g.expires_at AS grant_expires_at FROM actions a JOIN grants g ON g.id = a.grant_id WHERE a.status = ? ORDER BY a.created_at DESC LIMIT ?", status, n)
      : store.all("SELECT a.*, g.expires_at AS grant_expires_at FROM actions a JOIN grants g ON g.id = a.grant_id ORDER BY a.created_at DESC LIMIT ?", n);
    return rows.map((r) => ({ ...view(r), customer_id: r.customer_id, reason: r.reason, created_at: r.created_at, resolved_by: r.resolved_by }));
  }

  function getAction(actionId, token) {
    expireStaleApprovals();
    const r = store.get("SELECT * FROM actions WHERE id = ?", actionId);
    if (!r) throw new GateError(404, "action_not_found");
    if (token) { const g = authenticate(token); if (g.id !== r.grant_id) throw new GateError(404, "action_not_found"); }
    return view(r);
  }

  // ---------- reporting: the numbers a pilot is judged on ----------
  function stats({ days = 7, minutes_per_manual_action = 4 } = {}) {
    expireStaleApprovals();
    const d = Math.min(Math.max(Number(days) || 7, 1), 365);
    const mins = Math.min(Math.max(Number(minutes_per_manual_action) || 4, 0), 120);
    const since = clock() - d * DAY;
    const agg = (where, ...p) => store.get(`SELECT COUNT(*) n, COALESCE(SUM(amount),0) amount FROM actions WHERE created_at > ? AND ${where}`, since, ...p);
    const automated = agg("status = 'succeeded' AND resolved_by IS NULL");
    const approved = agg("status = 'succeeded' AND resolved_by IS NOT NULL");
    const waits = store.all("SELECT resolved_at - created_at w FROM actions WHERE created_at > ? AND resolved_at IS NOT NULL ORDER BY w", since).map((r) => r.w);
    const currencies = store.all("SELECT DISTINCT currency FROM actions WHERE created_at > ?", since).map((r) => r.currency);
    return {
      window_days: d,
      currency: currencies.length > 1 ? "mixed" : currencies[0] || null, // amounts below are only meaningful when not "mixed"
      automated, approved_by_human: approved,
      pending_approval: agg("status = 'pending_approval'"),
      rejected: agg("status = 'rejected'"), expired: agg("status = 'expired'"),
      failed: agg("status = 'failed'"), unknown: agg("status = 'unknown'"),
      blocked: store.get("SELECT COUNT(*) n, COALESCE(SUM(amount),0) amount FROM denials WHERE created_at > ?", since),
      blocked_by_reason: store.all("SELECT reason, COUNT(*) n, COALESCE(SUM(amount),0) amount FROM denials WHERE created_at > ? GROUP BY reason ORDER BY n DESC", since),
      by_kind: store.all("SELECT kind, COUNT(*) n, COALESCE(SUM(amount),0) amount FROM actions WHERE created_at > ? AND status = 'succeeded' GROUP BY kind", since),
      median_approval_wait_ms: waits.length ? waits[Math.floor(waits.length / 2)] : null,
      shadow: store.all("SELECT decision, reason, COUNT(*) n, COALESCE(SUM(amount),0) amount FROM dry_runs WHERE created_at > ? GROUP BY decision, reason ORDER BY n DESC", since),
      estimated_staff_minutes_saved: { value: automated.n * mins, assumption: `${mins} min per manually handled action (estimate; set minutes_per_manual_action)` },
      evidence: verifyEvidence(),
    };
  }

  // Back-compat helpers for the refund-only API.
  const requestRefund = (token, input, key) => requestAction("refund", token, input, key);
  const requestCredit = (token, input, key) => requestAction("credit", token, input, key);

  return {
    createGrant, revokeGrant, authenticate, lookupCharge,
    requestAction, requestRefund, requestCredit, evaluateAction,
    resolveApproval, reconcile, handleProcessorEvent, listActions, getAction, getRefund: getAction,
    verifyEvidence, stats, summary: stats, evidence: () => store.all("SELECT * FROM evidence ORDER BY seq"), policy: P,
  };
}

function view(r, replay = false) {
  return {
    id: r.id, kind: r.kind, status: r.status, decision_reason: r.decision_reason, charge: r.charge_id, amount: r.amount, currency: r.currency,
    ticket_id: r.ticket_id, agent_id: r.agent_id, processor_ref: r.processor_ref, approval_expires_at: r.approval_expires_at,
    ...(replay ? { idempotent_replay: true } : {}),
  };
}
function publicGrant(g) {
  const { id, customer_id, ticket_id, agent_id, currency, max_per_action, max_total, approval_above, expires_at, revoked_at } = g;
  return { id, customer_id, ticket_id, agent_id, currency, allowed_actions: JSON.parse(g.allowed_actions), max_per_action, max_total, approval_above, expires_at, revoked_at };
}
function sha256(s) { return createHash("sha256").update(s).digest("hex"); }
function str(v, f) { if (typeof v !== "string" || !v.trim() || v.length > 200) throw new GateError(400, "invalid_field", `${f} must be a non-empty string`); return v.trim(); }
function minor(v, f, allowZero = false) {
  if (!Number.isSafeInteger(v) || v < (allowZero ? 0 : 1)) throw new GateError(400, "invalid_amount", `${f} must be a ${allowZero ? "non-negative" : "positive"} integer in minor units (e.g. cents)`);
  return v;
}
function currency(v) { const c = String(v || "").toLowerCase(); if (!/^[a-z]{3}$/.test(c)) throw new GateError(400, "invalid_currency"); return c; }
