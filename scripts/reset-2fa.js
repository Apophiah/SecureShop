'use strict';
/**
 * Removes an administrator's two-factor authentication so they can set it up
 * again at their next login (ADR-15). For when both the phone and all
 * recovery codes are lost.
 *
 *   npm run reset-2fa -- admin@secureshop.local
 *
 * This needs access to the server, which is the point: it cannot be done
 * through the website. It also ends all of that admin's sessions and is
 * written to the audit log. Confirm the person's identity before running it.
 */
const { buildConfig } = require('../src/config');
const { openDatabase } = require('../src/db');
const { createAudit } = require('../src/security/audit');

const email = String(process.argv[2] || '').trim().toLowerCase();
if (!email) {
  console.error('Usage: npm run reset-2fa -- <admin email>');
  process.exit(1);
}

const db = openDatabase(buildConfig().dbPath);
const user = db.prepare("SELECT id, role FROM users WHERE email = ? AND deleted_at IS NULL").get(email);
if (!user || user.role !== 'admin') {
  console.error('No administrator account with that email.');
  db.close();
  process.exit(1);
}

const audit = createAudit(db);
db.transaction(() => {
  db.prepare('UPDATE users SET totp_secret = NULL, totp_last_step = 0, password_changed_at = ? WHERE id = ?').run(Date.now(), user.id);
  db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?').run(user.id);
  audit.log('mfa_reset_by_script', { userId: user.id, details: { by: 'server script' } });
})();
db.close();
console.log(`✔ Two-factor authentication removed for ${email}. All their sessions have ended.`);
console.log('  They will be asked to set it up again at their next login.');
