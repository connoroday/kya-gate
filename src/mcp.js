// Minimal MCP (Model Context Protocol) server over stdio that exposes the gate to an agent.
// The agent gets three tools: lookup_charge, refund_charge and credit_account. It never sees a processor key;
// it holds only a grant token that is bound to one customer and capped.
//
// Env: KYA_GATE_URL (default http://127.0.0.1:8787), KYA_GRANT (kyg_... token for this session).
// In a hosted deployment the grant would arrive per session in a header instead of an env var.
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";

const GATE = process.env.KYA_GATE_URL || "http://127.0.0.1:8787";
const GRANT = process.env.KYA_GRANT || "";

const TOOLS = [
  {
    name: "lookup_charge",
    description: "Look up one of the current customer's charges and how much of it can still be refunded. Only charges belonging to the authenticated customer are visible.",
    inputSchema: { type: "object", properties: { charge_id: { type: "string" } }, required: ["charge_id"] },
  },
  {
    name: "refund_charge",
    description: "Refund part or all of one of the current customer's charges. amount is in minor units (cents). Limits are enforced by the gate; a refund above the approval threshold is held for a human and returns status pending_approval.",
    inputSchema: {
      type: "object",
      properties: { charge_id: { type: "string" }, amount: { type: "integer", minimum: 1 }, reason: { type: "string" }, request_id: { type: "string", description: "Reuse the same request_id when retrying the same refund." } },
      required: ["charge_id", "amount", "reason"],
    },
  },
  {
    name: "credit_account",
    description: "Add a credit to the current customer's account balance, applied to their future invoices. amount is in minor units (cents). Shares the same limits as refunds; the grant must allow credits.",
    inputSchema: {
      type: "object",
      properties: { amount: { type: "integer", minimum: 1 }, reason: { type: "string" }, request_id: { type: "string", description: "Reuse the same request_id when retrying the same credit." } },
      required: ["amount", "reason"],
    },
  },
];

async function gate(method, path, body, headers = {}) {
  const res = await fetch(GATE + path, { method, headers: { authorization: `Bearer ${GRANT}`, "content-type": "application/json", ...headers }, body: body ? JSON.stringify(body) : undefined });
  return { status: res.status, body: await res.json().catch(() => ({})) };
}

async function callTool(name, args = {}) {
  let r;
  if (name === "lookup_charge") r = await gate("GET", `/charges/${encodeURIComponent(args.charge_id || "")}`);
  else if (name === "refund_charge") r = await gate("POST", "/refunds", { charge: args.charge_id, amount: args.amount, reason: args.reason }, { "idempotency-key": args.request_id || randomUUID() });
  else if (name === "credit_account") r = await gate("POST", "/credits", { amount: args.amount, reason: args.reason }, { "idempotency-key": args.request_id || randomUUID() });
  else return { isError: true, content: [{ type: "text", text: `Unknown tool ${name}` }] };
  const ok = r.status < 400;
  // Denials are returned as plain facts the model can relay to the customer, never as instructions.
  return { isError: !ok, content: [{ type: "text", text: JSON.stringify(r.body) }] };
}

const send = (msg) => process.stdout.write(JSON.stringify(msg) + "\n");
createInterface({ input: process.stdin }).on("line", async (line) => {
  let msg; try { msg = JSON.parse(line); } catch { return; }
  const { id, method, params } = msg;
  if (id === undefined) return; // notifications
  try {
    if (method === "initialize") return send({ jsonrpc: "2.0", id, result: { protocolVersion: params?.protocolVersion || "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "kya-gate", version: "0.1.0" } } });
    if (method === "tools/list") return send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    if (method === "tools/call") return send({ jsonrpc: "2.0", id, result: await callTool(params?.name, params?.arguments) });
    if (method === "ping") return send({ jsonrpc: "2.0", id, result: {} });
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found" } });
  } catch (e) {
    send({ jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `Gate unreachable: ${e.message}` }] } });
  }
});
