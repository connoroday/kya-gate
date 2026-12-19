# Security

kya-gate sits between AI agents and a payment processor, so security reports are very welcome.

**Please don't open a public issue for a vulnerability.** Use GitHub's private vulnerability reporting instead: the **Security** tab of this repository → **Report a vulnerability**.

Useful reports include a way for an agent holding a grant token to:

- move money to a customer other than the grant's customer
- exceed a per-action, grant, customer or org limit
- cause a duplicate refund or credit
- read data about other customers
- alter the evidence log without `GET /evidence` reporting it

This is an early-stage project with no bug bounty. I'll acknowledge reports within a few days.

## Running it safely

- Use a Stripe **restricted** key with only Charges Read, Refunds Write and Customers Write. Don't give the gate a full secret key.
- Keep `KYA_ADMIN_KEY` out of agents' reach. Agents should only ever see grant tokens.
- Put the gate behind TLS. It binds to 127.0.0.1 by default.
- The project is pre-1.0. Live keys are refused unless `KYA_ALLOW_LIVE=yes` is set.
