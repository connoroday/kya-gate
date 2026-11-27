// HTTP front door for kya-gate.
//   Merchant backend (Bearer KYA_ADMIN_KEY): POST /grants, POST /grants/:id/revoke,
//     POST /refunds/:id/approve|reject, POST /reconcile, GET /summary, GET /evidence
//   Agent (Bearer kyg_... grant token): GET /charges/:id, POST /refunds (Idempotency-Key), GET /refunds/:id
//
// Env: KYA_ADMIN_KEY (required), KYA_SECRET (>=32 chars, required), STRIPE_KEY (rk_test_... ;
//      omit to run against the in-memory mock), KYA_DB (sqlite path, default :memory:), PORT, HOST.
import { createServer } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { pathToFileURL } from "node:url";
import { openStore } from "./store.js";
import { createGate, GateError } from "./gate.js";
import { createStripeClient, createMockStripe } from "./stripe.js";

export function createApp({ gate, adminKey }) {
  if (!adminKey || adminKey.length < 24) throw new Error("KYA_ADMIN_KEY must be at least 24 characters");
  const isAdmin = (auth) => {
    const a = Buffer.from(auth || ""); const b = Buffer.from(`Bearer ${adminKey}`);
    return a.length === b.length && timingSafeEqual(a, b);
  };
  const bearer = (auth) => (/^Bearer (kyg_\S+)$/.exec(auth || "") || [])[1];

  return async function handle(req, body) {
    const url = new URL(req.url, "http://gate");
    const auth = req.headers.authorization;
    const m = (re) => re.exec(url.pathname);
    const admin = () => { if (!isAdmin(auth)) throw new GateError(401, "admin_auth_required"); };
    let r;
    if (req.method === "GET" && url.pathname === "/health") return [200, { ok: true }];
    if (req.method === "POST" && url.pathname === "/grants") { admin(); return [201, gate.createGrant(body)]; }
    if (req.method === "POST" && (r = m(/^\/grants\/(grant_[a-f0-9]{20})\/revoke$/))) { admin(); return [200, gate.revokeGrant(r[1], body?.reason)]; }
    if (req.method === "GET" && (r = m(/^\/charges\/([\w-]+)$/))) return [200, await gate.lookupCharge(bearer(auth), r[1])];
    if (req.method === "POST" && url.pathname === "/refunds") {
      const out = await gate.requestRefund(bearer(auth), body || {}, req.headers["idempotency-key"]);
      return [out.status === "pending_approval" ? 202 : 200, out];
    }
    if (req.method === "GET" && (r = m(/^\/refunds\/(kref_[a-f0-9]{20})$/))) {
      return [200, isAdmin(auth) ? gate.getRefund(r[1]) : gate.getRefund(r[1], bearer(auth) || "missing")];
    }
    if (req.method === "POST" && (r = m(/^\/refunds\/(kref_[a-f0-9]{20})\/(approve|reject)$/))) { admin(); return [200, await gate.resolveApproval(r[1], r[2] === "approve", body?.approver, body?.note)]; }
    if (req.method === "POST" && url.pathname === "/reconcile") { admin(); return [200, { results: await gate.reconcile() }]; }
    if (req.method === "GET" && url.pathname === "/summary") { admin(); return [200, gate.summary()]; }
    if (req.method === "GET" && url.pathname === "/evidence") { admin(); return [200, { verify: gate.verifyEvidence(), entries: gate.evidence() }]; }
    throw new GateError(404, "not_found");
  };
}

export function listen({ gate, adminKey, port = 8787, host = "127.0.0.1" }) {
  const handle = createApp({ gate, adminKey });
  const server = createServer(async (req, res) => {
    let status = 500, payload = { error: "internal_error" };
    try {
      const chunks = []; let size = 0;
      for await (const c of req) { size += c.length; if (size > 32768) throw new GateError(413, "body_too_large"); chunks.push(c); }
      let body = {};
      if (chunks.length) { try { body = JSON.parse(Buffer.concat(chunks)); } catch { throw new GateError(400, "invalid_json"); } }
      [status, payload] = await handle(req, body);
    } catch (e) {
      if (e instanceof GateError) { status = e.status; payload = { error: e.code, message: e.message }; }
      else console.error(e);
    }
    res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
    res.end(JSON.stringify(payload));
  });
  return new Promise((ok) => server.listen(port, host, () => ok(server)));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { KYA_ADMIN_KEY, KYA_SECRET, STRIPE_KEY, KYA_DB = ":memory:", PORT = "8787", HOST = "127.0.0.1" } = process.env;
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
  const gate = createGate({ store: openStore(KYA_DB), processor, secret: KYA_SECRET });
  await listen({ gate, adminKey: KYA_ADMIN_KEY, port: Number(PORT), host: HOST });
  console.log(`kya-gate listening on http://${HOST}:${PORT}`);
}
