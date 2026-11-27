// SQLite persistence for kya-gate. Uses node:sqlite (Node 22.5+ / 24).
import { DatabaseSync } from "node:sqlite";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL,
  ticket_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  currency TEXT NOT NULL,
  max_per_refund INTEGER NOT NULL,
  max_total INTEGER NOT NULL,
  approval_above INTEGER,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS refunds (
  id TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  idem_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  charge_id TEXT NOT NULL,
  customer_id TEXT NOT NULL,
  ticket_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK (amount > 0),
  currency TEXT NOT NULL,
  reason TEXT,
  status TEXT NOT NULL CHECK (status IN ('reserved','pending_approval','succeeded','failed','unknown','rejected','expired')),
  decision_reason TEXT,
  stripe_refund_id TEXT,
  approval_expires_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (grant_id, idem_key)
);
CREATE INDEX IF NOT EXISTS refunds_customer ON refunds(customer_id, created_at);
CREATE INDEX IF NOT EXISTS refunds_charge ON refunds(charge_id);
CREATE TABLE IF NOT EXISTS denials (
  id TEXT PRIMARY KEY,
  grant_id TEXT,
  charge_id TEXT,
  amount INTEGER,
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  type TEXT NOT NULL,
  ref TEXT,
  payload TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence is append-only'); END;
`;

export function openStore(path = ":memory:") {
  const db = new DatabaseSync(path);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;");
  db.exec(SCHEMA);
  return {
    db,
    run: (sql, ...p) => db.prepare(sql).run(...p),
    get: (sql, ...p) => db.prepare(sql).get(...p),
    all: (sql, ...p) => db.prepare(sql).all(...p),
    // Synchronous transaction. node:sqlite is synchronous, so nothing can interleave
    // inside fn; BEGIN IMMEDIATE also protects against other processes on the same file.
    tx(fn) {
      db.exec("BEGIN IMMEDIATE");
      try { const r = fn(); db.exec("COMMIT"); return r; }
      catch (e) { db.exec("ROLLBACK"); throw e; }
    },
    close: () => db.close(),
  };
}
