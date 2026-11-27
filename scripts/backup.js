'use strict';
/**
 * Backups (SR-21).
 *
 *   npm run backup               -> creates backups/secureshop-<timestamp>.db
 *   npm run backup -- --verify <file>
 *                                -> opens a backup in a temporary copy (a
 *                                   "test environment") and checks it is
 *                                   readable, consistent, and that the audit
 *                                   log chain is intact.
 *
 * Uses SQLite's online backup API, so it is safe while the shop is running.
 * Store copies away from the server (e.g. an external drive or cloud bucket)
 * so ransomware on the server cannot reach them.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const Database = require('better-sqlite3');
const { buildConfig, ROOT } = require('../src/config');
const { createAudit } = require('../src/security/audit');

async function backup() {
  const config = buildConfig();
  const dir = path.join(ROOT, 'backups');
  fs.mkdirSync(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const target = path.join(dir, `secureshop-${stamp}.db`);
  const db = new Database(config.dbPath, { readonly: true });
  await db.backup(target);
  db.close();
  fs.chmodSync(target, 0o600);
  console.log(`✔ Backup written to ${path.relative(ROOT, target)}`);
  return target;
}

function verify(file) {
  const tmp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'secureshop-restore-')), 'restored.db');
  fs.copyFileSync(file, tmp); // restore into a separate test location, never over the live database
  const db = new Database(tmp);
  const integrity = db.pragma('integrity_check', { simple: true });
  const counts = {};
  for (const t of ['users', 'products', 'orders', 'order_items', 'audit_log']) {
    counts[t] = db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get().n; // fixed table names, not user input
  }
  const chain = createAudit(db).verify();
  db.close();
  fs.rmSync(path.dirname(tmp), { recursive: true, force: true });
  console.log(`Integrity check: ${integrity}`);
  console.log('Rows restored:', counts);
  console.log(`Audit chain: ${chain.ok ? 'intact' : `BROKEN at entry #${chain.brokenAt}`} (${chain.count} entries)`);
  if (integrity !== 'ok' || !chain.ok) process.exit(1);
  console.log('✔ Restore test passed');
}

const args = process.argv.slice(2);
if (args[0] === '--verify') {
  if (!args[1]) {
    console.error('Usage: npm run backup -- --verify backups/<file>.db');
    process.exit(1);
  }
  verify(path.resolve(args[1]));
} else {
  backup().catch((err) => {
    console.error('Backup failed:', err.message);
    process.exit(1);
  });
}
