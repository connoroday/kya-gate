# kya-gate

Lets AI support agents issue **refunds and account credits** that can't go to the wrong customer, can't exceed what's refundable or what you allowed, and leave evidence that holds up in a security review or a chargeback dispute.

The agent never holds your Stripe key. When a customer authenticates in chat, your backend mints a short-lived **grant** bound to that customer, ticket and agent, listing the allowed actions and money caps. Every action goes through the gate, which checks the real charge at Stripe before money moves.

```
customer signs in ──► your backend ──POST /grants──► kya-gate ──(holds rk_ key)──► Stripe
                                                        ▲
AI agent ──MCP tools / HTTP with grant token────────────┘
staff ──/inbox approve/reject──► kya-gate           Stripe ──signed webhooks──► kya-gate
```

## What it enforces

| Control | Notes |
|---|---|
| Customer binding | Refunds only on charges whose `customer` matches the grant. Credits always land on the grant's customer. This is the main defense against prompt injection |
| Refundable balance | Charge amount minus already-refunded minus in-flight actions |
| Per-action cap, grant total | Shared across refunds and credits |
| Customer 30-day cap, org 24-hour cap | Across all grants and chat sessions. A new session doesn't reset them |
| Refund window, disputed charges | Configurable window. Refunds on disputed charges are blocked by default |
| Human approval above a threshold | Holds budget, expires after 15 min, re-checks the live charge before paying |
| Exactly-once execution | Idempotency keys end to end. Concurrent retries return one action |
| Ambiguous outcomes | Timeouts become `unknown` and stay budgeted. Reconciliation finds the action at Stripe by metadata or retries safely. Orphaned reservations (crash mid-call) are recovered the same way |
| Async failures | Signed `charge.refund.updated` webhooks mark failed refunds and release budget. Disputes are linked in the evidence |
| Evidence | Hash-chained, append-only log of every grant, decision, denial, approval, outcome and event |

## Run it

Node 22.5+ (built-in `node:sqlite`). No dependencies.

```sh
npm test       # 29 tests: adversarial matrix, HTTP + MCP end to end, real Stripe adapter vs a wire-format fake
npm run demo   # 60-second offline story for discovery calls

# Local server with the in-memory mock processor; open http://127.0.0.1:8787/inbox
KYA_ADMIN_KEY=$(openssl rand -hex 16) KYA_SECRET=$(openssl rand -hex 32) npm start

# Stripe test mode
STRIPE_KEY=rk_test_... STRIPE_WEBHOOK_SECRET=whsec_... KYA_ADMIN_KEY=... KYA_SECRET=... KYA_DB=gate.sqlite npm start
```

Live keys are refused unless `KYA_ALLOW_LIVE=yes`. Don't set it yet.

### First run against real Stripe (test mode)

```sh
STRIPE_SETUP_KEY=sk_test_... STRIPE_KEY=rk_test_... npm run smoke
```

This creates two test customers with real test charges and checks: own-charge lookup, cross-customer hiding, refund execution with metadata, idempotent replay (one refund at Stripe), cross-customer denial, caps, a balance credit (customer balance −1500), shared budgets, disputed-charge blocking, reconciliation and evidence. The gate's restricted key needs **Charges: Read, Refunds: Write, Customers: Write** (for balance credits).

The script passes against a local fake that follows Stripe's wire format (`test/stripe-adapter.test.js`). It has **not yet been run against Stripe itself**. That's the first thing to do with a test key.

## API

| Who | Endpoint | Purpose |
|---|---|---|
| Your backend (admin key) | `POST /grants` | `{customer_id, ticket_id, agent_id, currency, allowed_actions?: ["refund","credit"], max_per_action, max_total, approval_above?, ttl_ms?}` → `{grant, token}`. Defaults to refunds only |
| | `POST /grants/:id/revoke` | End authority immediately (e.g. the chat closed) |
| Agent (grant token) | `GET /charges/:id` | Refundable balance, only for the customer's own charges |
| | `POST /refunds`, `POST /credits` | Requires `Idempotency-Key`. Returns 200 `succeeded`/`unknown`/`failed`, 202 `pending_approval`, or 403 with a reason code |
| | `POST /refunds?dry_run=1`, `/credits?dry_run=1` | **Shadow mode:** `would_allow` / `would_escalate` / `would_deny`, with nothing reserved or executed |
| Staff (admin key) | `GET /inbox` | Approval inbox (web page) |
| | `GET /actions?status=pending_approval`, `POST /actions/:id/approve` or `reject` | Same as the inbox, over the API |
| | `GET /stats?days=7&minutes_per_manual_action=4` | Automated vs human-approved totals, blocked attempts by reason, shadow results, estimated staff minutes saved (assumption stated in the response) |
| | `POST /reconcile`, `GET /evidence` | Runs every 60 s automatically; evidence with chain verification |
| Stripe | `POST /webhooks/stripe` | Verified with `STRIPE_WEBHOOK_SECRET`; subscribe to `charge.refund.updated` and `charge.dispute.created` |

MCP server for agents: `KYA_GATE_URL=http://127.0.0.1:8787 KYA_GRANT=kyg_... npm run mcp` exposes `lookup_charge`, `refund_charge` and `credit_account`.

Optional: `SLACK_WEBHOOK_URL=https://hooks.slack.com/...` plus `PUBLIC_URL` posts a short notice when an action needs approval. It includes the ticket ID only, no customer ID.

## Pilot playbook

1. **Shadow week:** the customer's agent keeps its current refund path, and every refund is mirrored to `?dry_run=1`. `GET /stats` → `shadow` shows what would have been blocked or escalated.
2. **Enforce in test mode:** run `npm run smoke`, then point the agent's MCP config at the gate with test keys.
3. **Live with low caps:** small `max_per_action`, approvals above a low threshold, and a weekly `stats` review with the customer.

## Honest limits

- Single process on SQLite. Atomicity comes from SQLite transactions. Multiple instances need Postgres with row locks, or a single writer.
- The evidence chain detects edits but isn't anchored externally. Publish the head hash daily (for example to object-locked storage) for real tamper-evidence.
- Customer binding trusts `charge.customer`. Guest checkouts with no Stripe customer need a different binding (order ID + verified email).
- The grant is only as strong as the merchant's chat authentication.
- The inbox uses one shared admin key, not per-person accounts. Approver names are typed in by the person approving, not verified.
- An approval can be executed after the grant's own expiry, as long as it's inside the 15-minute approval window.
- Stats totals are only meaningful in a single currency (`currency: "mixed"` warns otherwise).

## License

Apache-2.0. This is a placeholder choice for the open-source plan; change it before publishing if you prefer another license.
