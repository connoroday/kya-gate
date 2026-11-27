// HTTP front door for kya-gate.
//   Merchant backend / staff (Bearer KYA_ADMIN_KEY):
//     POST /grants, POST /grants/:id/revoke, GET /actions?status=, GET /actions/:id,
//     POST /actions/:id/approve|reject, POST /reconcile, GET /stats, GET /evidence
//   Agent (Bearer kyg_... grant token):
//     GET /charges/:id, POST /refunds, POST /credits (Idempotency-Key required),
//     POST /refunds?dry_run=1, POST /credits?dry_run=1 (shadow mode: decision only), GET /actions/:id
//   Stripe: POST /webhooks/stripe (Stripe-Signature verified with STRIPE_WEBHOOK_SECRET)
//   Staff UI: GET /inbox (approval inbox; asks for the admin key in the browser)
//
// Env: KYA_ADMIN_KEY (required), KYA_SECRET (>=32 chars, required), STRIPE_KEY (rk_test_... ;
//      omit to run against the in-memory mock), STRIPE_WEBHOOK_SECRET, KYA_DB (sqlite path,
//      default :memory:), SLACK_WEBHOOK_URL (optional escalation notices), PUBLIC_URL, PORT, HOST,
//      RECONCILE_INTERVAL_MS (default 60000).
import { createServer } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { openStore } from "./store.js";
import { createGate, GateError } from "./gate.js";
import { createStripeClient, createMockStripe, verifyStripeSignature } from "./stripe.js";

const INBOX_HTML = readFileSync(new URL("./inbox.html", import.meta.url), "utf8");
const ACTION_ID = "(kact_[a-f0-9]{20})";

export function createApp({ gate, adminKey, webhookSecret = null, clock = () => Date.now() }) {
  if (!adminKey || adminKey.length < 24) throw new Error("KYA_ADMIN_KEY must be at least 24 characters");
  const isAdmin = (auth) => {
    const a = Buffer.from(auth || ""); const b = Buffer.from(`Bearer ${adminKey}`);
    return a.length === b.length && timingSafeEqual(a, b);
  };
  const bearer = (auth) => (/^Bearer (kyg_\S+)$/.exec(auth || "") || [])[1];

  // Returns [status, body, contentType?]. rawBody is the exact request bytes as a string.
  return async function handle(req, rawBody) {
    const url = new URL(req.url, "http://gate");
    const path = url.pathname;
    const auth = req.headers.authorization;
    const m = (re) => re.exec(path);
    const admin = () => { if (!isAdmin(auth)) throw new GateError(401, "admin_auth_required"); };
    const json = () => { if (!rawBody) return {}; try { return JSON.parse(rawBody); } catch { throw new GateError(400, "invalid_json"); } };
    let r;
    if (req.method === "GET" && path === "/health") return [200, { ok: true }];
    if (req.method === "GET" && path === "/inbox") return [200, INBOX_HTML, "text/html; charset=utf-8"];

    if (req.method === "POST" && path === "/webhooks/stripe") {
      if (!webhookSecret) throw new GateError(503, "webhook_not_configured");
      if (!verifyStripeSignature(rawBody, req.headers["stripe-signature"], webhookSecret, { nowSeconds: Math.floor(clock() / 1000) })) throw new GateError(400, "invalid_signature");
      return [200, gate.handleProcessorEvent(json())];
    }

    if (req.method === "POST" && path === "/grants") { admin(); return [201, gate.createGrant(json())]; }
    if (req.method === "POST" && (r = m(/^\/grants\/(grant_[a-f0-9]{20})\/revoke$/))) { admin(); return [200, gate.revokeGrant(r[1], json().reason)]; }
    if (req.method === "GET" && (r = m(/^\/charges\/([\w-]+)$/))) return [200, await gate.lookupCharge(bearer(auth), r[1])];

    if (req.method === "POST" && (r = m(/^\/(refunds|credits)$/))) {
      const kind = r[1] === "refunds" ? "refund" : "credit";
      if (url.searchParams.get("dry_run") === "1") return [200, await gate.evaluateAction(kind, bearer(auth), json())];
      const out = await gate.requestAction(kind, bearer(auth), json(), req.headers["idempotency-key"]);
      return [out.status === "pending_approval" ? 202 : 200, out];
    }

    if (req.method === "GET" && path === "/actions") { admin(); return [200, { data: gate.listActions({ status: url.searchParams.get("status") || undefined, limit: url.searchParams.get("limit") }) }]; }
    if (req.method === "GET" && (r = m(new RegExp(`^/(?:actions|refunds)/${ACTION_ID}$`)))) {
      return [200, isAdmin(auth) ? gate.getAction(r[1]) : gate.getAction(r[1], bearer(auth) || "missing")];
    }
    if (req.method === "POST" && (r = m(new RegExp(`^/(?:actions|refunds)/${ACTION_ID}/(approve|reject)$`)))) {
      admin(); const b = json();
      return [200, await gate.resolveApproval(r[1], r[2] === "approve", b.approver, b.note)];
    }
    if (req.method === "POST" && path === "/reconcile") { admin(); return [200, { results: await gate.reconcile() }]; }
    if (req.method === "GET" && (path === "/stats" || path === "/summary")) {
      admin();
      return [200, gate.stats({ days: url.searchParams.get("days"), minutes_per_manual_action: url.searchParams.get("minutes_per_manual_action") })];
    }
    if (req.method === "GET" && path === "/evidence") { admin(); return [200, { verify: gate.verifyEvidence(), entries: gate.evidence() }]; }
    throw new GateError(404, "not_found");
  };
}

export function listen({ gate, adminKey, webhookSecret, port = 8787, host = "127.0.0.1" }) {
  const handle = createApp({ gate, adminKey, webhookSecret });
  const server = createServer(async (req, res) => {
    let status = 500, payload = { error: "internal_error" }, type = "application/json";
    try {
      const chunks = []; let size = 0;
      for await (const c of req) { size += c.length; if (size > 65536) throw new GateError(413, "body_too_large"); chunks.push(c); }
      [status, payload, type = "application/json"] = await handle(req, Buffer.concat(chunks).toString("utf8"));
    } catch (e) {
      if (e instanceof GateError) { status = e.status; payload = { error: e.code, message: e.message }; }
      else console.error(e);
    }
    const headers = { "content-type": type, "cache-control": "no-store", "x-content-type-options": "nosniff" };
    if (type.startsWith("text/html")) {
      headers["content-security-policy"] = "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
      headers["referrer-policy"] = "no-referrer";
    }
    res.writeHead(status, headers);
    res.end(typeof payload === "string" ? payload : JSON.stringify(payload));
  });
  return new Promise((ok) => server.listen(port, host, () => ok(server)));
}

// Posts a short escalation notice to a Slack incoming webhook. Contains no customer PII beyond
// the ticket ID; staff open the inbox to decide. fetchImpl is injectable for tests.
export function slackNotifier(webhookUrl, { publicUrl = "", fetchImpl = fetch } = {}) {
  if (!/^https:\/\/hooks\.slack\.com\//.test(webhookUrl || "")) throw new Error("SLACK_WEBHOOK_URL must be a https://hooks.slack.com/ URL");
  return async ({ action }) => {
    const amount = `${(action.amount / 100).toFixed(2)} ${action.currency.toUpperCase()}`;
    const text = `Agent ${action.agent_id} wants to issue a ${action.kind} of ${amount} on ticket ${action.ticket_id}. Expires in 15 min.${publicUrl ? ` Review: ${publicUrl}/inbox` : ""}`;
    const res = await fetchImpl(webhookUrl, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text }), signal: AbortSignal.timeout(5000) });
    if (!res.ok) throw new Error(`Slack responded ${res.status}`);
  };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { KYA_ADMIN_KEY, KYA_SECRET, STRIPE_KEY, STRIPE_WEBHOOK_SECRET, SLACK_WEBHOOK_URL, PUBLIC_URL = "", KYA_DB = ":memory:", PORT = "8787", HOST = "127.0.0.1", RECONCILE_INTERVAL_MS = "60000" } = process.env;
  let processor;
  if (STRIPE_KEY) {
    if (STRIPE_KEY.includes("_live_") && process.env.KYA_ALLOW_LIVE !== "yes") throw new Error("Refusing a live Stripe key. This is a prototype; use rk_test_ keys.");
    processor = createStripeClient(STRIPE_KEY);
  } else {
    processor = createMockStripe();
    processor.addCharge({ id: "ch_demo_1", customer: "cus_demo", amount: 4999 });
    processor.addCharge({ id: "ch_other_1", customer: "cus_other", amount: 99900 });
    console.log("No STRIPE_KEY: using in-memory mock processor with ch_demo_1 (cus_demo) and ch_other_1 (cus_other).");
  }
  const notify = SLACK_WEBHOOK_URL ? slackNotifier(SLACK_WEBHOOK_URL, { publicUrl: PUBLIC_URL }) : null;
  const gate = createGate({ store: openStore(KYA_DB), processor, secret: KYA_SECRET, notify });
  await listen({ gate, adminKey: KYA_ADMIN_KEY, webhookSecret: STRIPE_WEBHOOK_SECRET || null, port: Number(PORT), host: HOST });
  // Resolve ambiguous processor outcomes on a schedule rather than waiting for someone to ask.
  const every = Number(RECONCILE_INTERVAL_MS);
  if (every > 0) setInterval(() => gate.reconcile().catch((e) => console.error("reconcile failed:", e.message)), every).unref();
  console.log(`kya-gate listening on http://${HOST}:${PORT} (inbox: /inbox)`);
}
