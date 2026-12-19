// SQLite persistence for kya-gate. Uses the built-in node:sqlite (Node 22.13+, no flag needed).
// Loaded with getBuiltinModule rather than a static import so older Node versions get a clear
// message instead of a link-time "No such built-in module" error.
const sqlite = process.getBuiltinModule?.("node:sqlite");
if (!sqlite) {
  console.error(`kya-gate needs Node 22.13 or newer (built-in node:sqlite). You have ${process.versions.node}. Install the current LTS from https://nodejs.org`);
  process.exit(1);
}
const { DatabaseSync } = sqlite;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL,
  ticket_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  currency TEXT NOT NULL,
  allowed_actions TEXT NOT NULL,          -- JSON array: ["refund"], ["refund","credit"]
  max_per_action INTEGER NOT NULL,
  max_total INTEGER NOT NULL,
  approval_above INTEGER,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);
-- One row per money-out action (refund or account credit). All kinds share the same budgets.
CREATE TABLE IF NOT EXISTS actions (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('refund','credit')),
  grant_id TEXT NOT NULL REFERENCES grants(id),
  idem_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  charge_id TEXT,
  customer_id TEXT NOT NULL,
  ticket_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK (amount > 0),
  currency TEXT NOT NULL,
  reason TEXT,
  status TEXT NOT NULL CHECK (status IN ('reserved','pending_approval','succeeded','failed','unknown','rejected','expired')),
  decision_reason TEXT,
  processor_ref TEXT,
  approval_expires_at INTEGER,
  resolved_by TEXT,
  resolved_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (grant_id, idem_key),
  CHECK (kind != 'refund' OR charge_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS actions_customer ON actions(customer_id, created_at);
CREATE INDEX IF NOT EXISTS actions_charge ON actions(charge_id);
CREATE INDEX IF NOT EXISTS actions_status ON actions(status);
CREATE TABLE IF NOT EXISTS denials (
  id TEXT PRIMARY KEY,
  grant_id TEXT,
  kind TEXT,
  charge_id TEXT,
  amount INTEGER,
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
-- Shadow-mode evaluations: what the gate would have decided, nothing reserved or executed.
CREATE TABLE IF NOT EXISTS dry_runs (
  id TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  charge_id TEXT,
  amount INTEGER,
  decision TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS processor_events (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  received_at INTEGER NOT NULL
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
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
  db.exec(SCHEMA);
  let depth = 0;
  return {
    db,
    run: (sql, ...p) => db.prepare(sql).run(...p),
    get: (sql, ...p) => db.prepare(sql).get(...p),
    all: (sql, ...p) => db.prepare(sql).all(...p),
    // Synchronous transaction. node:sqlite is synchronous, so nothing in this process can
    // interleave inside fn; BEGIN IMMEDIATE also protects against other processes on the file.
    // Nested calls join the outer transaction.
    tx(fn) {
      if (depth > 0) return fn();
      db.exec("BEGIN IMMEDIATE"); depth++;
      try { const r = fn(); db.exec("COMMIT"); return r; }
      catch (e) { db.exec("ROLLBACK"); throw e; }
      finally { depth--; }
    },
    close: () => db.close(),
  };
}
