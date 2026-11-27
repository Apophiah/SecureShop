'use strict';
/**
 * Database access.
 *
 * SR-10: every query in this project is a prepared statement with bound
 *        parameters (better-sqlite3 `prepare(...).run/get/all(params)`).
 *        SQL is never built by joining strings with user input.
 * SR-16: the audit_log table is append-only (triggers block UPDATE/DELETE)
 *        and each row is hash-chained to the previous one.
 * SR-13: prices are stored as integers in the database and are the only
 *        source of truth for order totals.
 */
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id                  INTEGER PRIMARY KEY AUTOINCREMENT,
  email               TEXT    NOT NULL UNIQUE COLLATE NOCASE,
  name                TEXT    NOT NULL,
  password_hash       TEXT    NOT NULL,
  role                TEXT    NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'admin')),
  failed_logins       INTEGER NOT NULL DEFAULT 0,
  locked_until        INTEGER,
  password_changed_at INTEGER NOT NULL,
  created_at          INTEGER NOT NULL,
  deleted_at          INTEGER,         -- set when the account is deleted and anonymised
  totp_secret         TEXT,            -- 2FA secret, AES-256-GCM encrypted (admins)
  totp_last_step      INTEGER NOT NULL DEFAULT 0 -- last accepted 2FA time step (no code reuse)
);

-- One-time 2FA recovery codes, stored only as SHA-256 hashes.
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id   INTEGER NOT NULL REFERENCES users(id),
  code_hash TEXT    NOT NULL UNIQUE,
  used_at   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON mfa_recovery_codes(user_id);

-- Sign-ups waiting for email confirmation. The account is created in "users"
-- only when the emailed link is confirmed, so the sign-up form never has to
-- say whether an email is already registered (no account enumeration).
CREATE TABLE IF NOT EXISTS pending_registrations (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  email         TEXT    NOT NULL COLLATE NOCASE,
  name          TEXT    NOT NULL,
  password_hash TEXT    NOT NULL,
  token_hash    TEXT    NOT NULL UNIQUE,
  expires_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_email ON pending_registrations(email);

CREATE TABLE IF NOT EXISTS products (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT    NOT NULL,
  description TEXT    NOT NULL DEFAULT '',
  price       INTEGER NOT NULL CHECK (price >= 0),
  stock       INTEGER NOT NULL DEFAULT 0 CHECK (stock >= 0),
  image       TEXT,
  active      INTEGER NOT NULL DEFAULT 1,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  category    TEXT    NOT NULL DEFAULT 'accessories',
  brand       TEXT    NOT NULL DEFAULT '',
  old_price   INTEGER CHECK (old_price IS NULL OR old_price >= 0), -- "was" price, shows a discount
  featured    INTEGER NOT NULL DEFAULT 0
);

-- Customer reviews: one per customer per product, rating 1-5.
CREATE TABLE IF NOT EXISTS product_reviews (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  product_id INTEGER NOT NULL REFERENCES products(id),
  user_id    INTEGER NOT NULL REFERENCES users(id),
  rating     INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
  comment    TEXT    NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE (product_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_reviews_product ON product_reviews(product_id);

CREATE TABLE IF NOT EXISTS orders (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id          INTEGER NOT NULL REFERENCES users(id),
  status           TEXT    NOT NULL CHECK (status IN ('pending_payment', 'paid', 'payment_failed', 'shipped', 'delivered', 'cancelled')),
  total            INTEGER NOT NULL CHECK (total >= 0),
  payment_ref      TEXT    NOT NULL UNIQUE,
  shipping_name    TEXT    NOT NULL,
  shipping_address TEXT    NOT NULL,
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);

CREATE TABLE IF NOT EXISTS order_items (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id   INTEGER NOT NULL REFERENCES orders(id),
  product_id INTEGER NOT NULL REFERENCES products(id),
  name       TEXT    NOT NULL,
  unit_price INTEGER NOT NULL CHECK (unit_price >= 0),
  quantity   INTEGER NOT NULL CHECK (quantity > 0)
);

CREATE TABLE IF NOT EXISTS password_resets (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id),
  token_hash TEXT    NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  used       INTEGER NOT NULL DEFAULT 0
);

-- Simulated third-party payment gateway (sandbox). In a real deployment this
-- data lives at the payment provider, not in the shop database.
CREATE TABLE IF NOT EXISTS gateway_sessions (
  ref        TEXT    PRIMARY KEY,
  amount     INTEGER NOT NULL,
  currency   TEXT    NOT NULL,
  status     TEXT    NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'succeeded', 'declined')),
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts        INTEGER NOT NULL,
  user_id   INTEGER,
  event     TEXT    NOT NULL,
  details   TEXT    NOT NULL DEFAULT '',
  ip        TEXT    NOT NULL DEFAULT '',
  prev_hash TEXT    NOT NULL,
  hash      TEXT    NOT NULL
);

-- Speeds up the security alert queries (event + time window).
CREATE INDEX IF NOT EXISTS idx_audit_event_ts ON audit_log(event, ts);

CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
`;

/** Brings databases created by older versions up to the current schema. */
function migrate(db) {
  const userColumns = db.prepare('PRAGMA table_info(users)').all().map((c) => c.name);
  if (!userColumns.includes('deleted_at')) db.exec('ALTER TABLE users ADD COLUMN deleted_at INTEGER');
  if (!userColumns.includes('totp_secret')) db.exec('ALTER TABLE users ADD COLUMN totp_secret TEXT');
  if (!userColumns.includes('totp_last_step')) db.exec('ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0');

  // Catalogue fields added in the storefront redesign.
  const productColumns = db.prepare('PRAGMA table_info(products)').all().map((c) => c.name);
  if (!productColumns.includes('category')) db.exec("ALTER TABLE products ADD COLUMN category TEXT NOT NULL DEFAULT 'accessories'");
  if (!productColumns.includes('brand')) db.exec("ALTER TABLE products ADD COLUMN brand TEXT NOT NULL DEFAULT ''");
  if (!productColumns.includes('old_price')) db.exec('ALTER TABLE products ADD COLUMN old_price INTEGER CHECK (old_price IS NULL OR old_price >= 0)');
  if (!productColumns.includes('featured')) db.exec('ALTER TABLE products ADD COLUMN featured INTEGER NOT NULL DEFAULT 0');
}

function openDatabase(dbPath) {
  if (dbPath !== ':memory:') fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.pragma('trusted_schema = OFF'); // do not let schema objects call unsafe functions
  db.exec(SCHEMA);
  migrate(db);
  if (dbPath !== ':memory:') {
    // Database file readable/writable by the application user only.
    try { fs.chmodSync(dbPath, 0o600); } catch { /* not supported on every OS */ }
  }
  return db;
}

module.exports = { openDatabase };
