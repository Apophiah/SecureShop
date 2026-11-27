'use strict';
/**
 * Tamper-evident audit log (SR-16, "Accounting" in AAA).
 *
 * Each entry stores the SHA-256 hash of its own content plus the hash of the
 * previous entry. Changing or deleting any row breaks the chain, which
 * verify() detects. Database triggers additionally refuse UPDATE and DELETE.
 */
const crypto = require('crypto');

const GENESIS = '0'.repeat(64);

function entryHash(e) {
  return crypto
    .createHash('sha256')
    .update([e.prev_hash, e.ts, e.user_id ?? '', e.event, e.details, e.ip].join('|'))
    .digest('hex');
}

function createAudit(db) {
  const lastStmt = db.prepare('SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1');
  const insertStmt = db.prepare(
    'INSERT INTO audit_log (ts, user_id, event, details, ip, prev_hash, hash) VALUES (@ts, @user_id, @event, @details, @ip, @prev_hash, @hash)'
  );
  const allStmt = db.prepare('SELECT * FROM audit_log ORDER BY id ASC');

  const append = db.transaction((entry) => {
    const last = lastStmt.get();
    entry.prev_hash = last ? last.hash : GENESIS;
    entry.hash = entryHash(entry);
    insertStmt.run(entry);
  });

  function log(event, { userId = null, ip = '', details = {} } = {}) {
    append({
      ts: Date.now(),
      user_id: userId,
      event,
      details: JSON.stringify(details),
      ip: String(ip || ''),
    });
  }

  function verify() {
    let prev = GENESIS;
    let count = 0;
    for (const row of allStmt.iterate()) {
      if (row.prev_hash !== prev || entryHash(row) !== row.hash) {
        return { ok: false, count, brokenAt: row.id };
      }
      prev = row.hash;
      count += 1;
    }
    return { ok: true, count };
  }

  return { log, verify };
}

/**
 * Privacy for the audit log: emails are never written to it. For events
 * about an email that has no account (e.g. a failed login with a mistyped or
 * guessed address, or even a password typed into the email field), only a
 * short keyed fingerprint is stored. The same input always gives the same
 * fingerprint, so repeated attempts can still be linked, but the typed text
 * cannot be read back or recovered by hashing a word list without the key.
 *
 * The key is derived from SESSION_SECRET with HKDF. Rotating that secret
 * changes all future fingerprints.
 */
function createEmailFingerprint(secret) {
  const key = Buffer.from(crypto.hkdfSync('sha256', secret, Buffer.alloc(0), 'secureshop:audit-email-fingerprint', 32));
  return (email) => crypto.createHmac('sha256', key).update(String(email).trim().toLowerCase()).digest('hex').slice(0, 16);
}

module.exports = { createAudit, createEmailFingerprint };
