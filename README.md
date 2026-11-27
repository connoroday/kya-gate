# kya-gate

An enforcement gateway for refunds issued by AI support agents. The agent never holds the Stripe key. It holds a short-lived **grant** that is bound to one customer, one ticket and one agent, with money caps. Every refund goes through the gate, which checks the real charge at Stripe before any money moves.

This is the "trusted executor" that the earlier KYA prototype listed as its main missing piece. The old `/api/policy-decisions` endpoint returned `execution_authorized: false` and anyone with the Stripe key could skip it. This one can't be skipped, because the gate is the only thing holding the key.

## Why this shape

Generic MCP gateways (PolicyLayer, Strac, Gravitee) can rate-limit `create_refund` or cap `args.amount`. What they don't know about is money:

| Control | Generic gateway | kya-gate |
|---|---|---|
| Refund only charges belonging to the customer in *this* conversation | no | yes (main defense against prompt injection) |
| Refund ≤ remaining refundable balance, including other in-flight refunds | no | yes |
| Cumulative caps per grant, per customer (30d, across sessions) and per org (24h) | partial (call counts) | yes, in cents, reserved atomically |
| Refund window, block refunds on disputed charges | no | yes |
| Human approval that holds budget, expires, and re-checks the live charge before paying | approval only | yes |
| Timeout handling: an "unknown" outcome stays budgeted until reconciled, retried with the same idempotency key | no | yes |
| Hash-chained evidence linking ticket → grant → decision → Stripe refund ID | logs | yes |

## Run it

Node 22.5+ (uses built-in `node:sqlite`). No dependencies.

```sh
npm test         # 18 tests: adversarial matrix + end-to-end over HTTP and MCP
npm run demo     # 60-second story for discovery calls (offline, mock processor)

KYA_ADMIN_KEY=$(openssl rand -hex 16) KYA_SECRET=$(openssl rand -hex 32) npm start   # mock processor
STRIPE_KEY=rk_test_... KYA_ADMIN_KEY=... KYA_SECRET=... KYA_DB=gate.sqlite npm start  # Stripe test mode
```

Live keys are refused unless `KYA_ALLOW_LIVE=yes`. Don't set it yet.

## Flow

1. **The merchant backend** (with the admin key) calls `POST /grants` when a customer authenticates in chat:
   `{customer_id, ticket_id, agent_id, currency, max_per_refund, max_total, approval_above?, ttl_ms?}` → returns a `kyg_…` token.
2. **The agent** gets that token through the MCP server (`KYA_GRANT=kyg_… npm run mcp`), which exposes `lookup_charge` and `refund_charge`. Over HTTP: `GET /charges/:id`, and `POST /refunds` with an `Idempotency-Key`.
3. **The gate** decides: `succeeded`, `pending_approval` (202), or a 403 with a machine-readable reason.
4. **People** handle held refunds with `POST /refunds/:id/approve|reject`. A scheduler should call `POST /reconcile` to resolve `unknown` outcomes. `GET /evidence` returns the chain and whether it verifies.

## Honest limits

- The Stripe adapter follows Stripe's documented REST API, but it has **not been run against Stripe** (the environment this was built in had no network). First job: run the test-mode checklist below.
- It runs as a single process on SQLite. Atomicity comes from SQLite transactions. Running several instances needs Postgres with row locks, or one writer.
- The evidence chain detects edits to the log. It doesn't stop someone with full database and code access from rewriting everything. Anchor the head hash externally (e.g. emailed daily, or stored in an S3 bucket with object lock) for real tamper-evidence.
- Charge ownership trusts `charge.customer`. Guest checkouts with no Stripe customer need a different binding (e.g. order ID + verified email). Decide this with a design partner.
- The grant is only as good as the merchant's customer authentication. The gate makes sure the agent can't go beyond what the merchant authorized. It doesn't decide who the customer is.
- No dashboard yet. Approvals happen through the API.

## Stripe test-mode checklist (next session)

1. Create a restricted key with Refunds: write, Charges: read, everything else: none. Tag it as an agent key.
2. Create two test customers with charges, start the gate with `STRIPE_KEY=rk_test_…`, and replay `demo/demo.js` against HTTP.
3. Confirm `metadata.kya_refund_id` shows on the refunds in the Stripe dashboard, and that `GET /v1/refunds?charge=` finds them for reconciliation.
4. Add a `charge.refund.updated` webhook handler so asynchronous refund failures move `succeeded` → `failed`.
