'use strict';
/**
 * Security alerts for administrators (OWASP A09:2025 Logging and Alerting).
 *
 * Alerts are worked out from the audit log each time an admin page is
 * opened. Nothing is written or changed, so the hash chain is unaffected.
 * The rules and thresholds are deliberately simple and listed in RULES below.
 */

const MINUTE = 60 * 1000;

const RULES = {
  // Many failed logins from one IP address: password guessing or stuffing.
  failedLoginsPerIp: { threshold: 5, windowMs: 15 * MINUTE },
  // Many blocked requests from one IP: probing other users' orders, the
  // admin area, or forged forms.
  blockedRequestsPerIp: { threshold: 5, windowMs: 15 * MINUTE },
  // Any of these in the last 24 hours deserves a look.
  recentEvents: {
    windowMs: 24 * 60 * MINUTE,
    events: {
      account_locked: { level: 'warning', title: 'Accounts locked after repeated failed logins' },
      payment_signature_invalid: { level: 'critical', title: 'Forged or invalid payment results' },
      upload_rejected: { level: 'warning', title: 'Rejected file uploads (possible web shell attempt)' },
      // Only reachable after a CORRECT admin password: someone may know it.
      mfa_failed: { level: 'critical', title: 'Wrong two-factor codes after a correct admin password' },
      mfa_enrolled: { level: 'warning', title: 'Two-factor authentication set up on an admin account (check it was the real admin)' },
      mfa_recovery_code_used: { level: 'warning', title: 'Admin logins with a recovery code' },
      mfa_reset_by_script: { level: 'warning', title: 'Two-factor authentication reset on the server' },
    },
  },
};

function createAlerts(db) {
  const failedByIp = db.prepare(
    "SELECT ip, COUNT(*) AS n, MAX(ts) AS last FROM audit_log WHERE event = 'login_failed' AND ts > ? GROUP BY ip HAVING n >= ? ORDER BY n DESC"
  );
  const blockedByIp = db.prepare(
    "SELECT ip, COUNT(*) AS n, MAX(ts) AS last FROM audit_log WHERE event IN ('access_denied', 'csrf_rejected') AND ts > ? GROUP BY ip HAVING n >= ? ORDER BY n DESC"
  );
  const recent = db.prepare('SELECT COUNT(*) AS n, MAX(ts) AS last FROM audit_log WHERE event = ? AND ts > ?');

  /** Returns the current alerts, most serious first. */
  function current(now = Date.now()) {
    const alerts = [];
    const f = RULES.failedLoginsPerIp;
    for (const row of failedByIp.all(now - f.windowMs, f.threshold)) {
      alerts.push({
        level: 'critical',
        title: `${row.n} failed logins from ${row.ip || 'an unknown address'} in the last ${f.windowMs / MINUTE} minutes`,
        detail: 'Possible password guessing. Check for a login_success from the same address; block it at the firewall if it continues.',
        last: row.last,
      });
    }
    const b = RULES.blockedRequestsPerIp;
    for (const row of blockedByIp.all(now - b.windowMs, b.threshold)) {
      alerts.push({
        level: 'warning',
        title: `${row.n} blocked requests (access denied or CSRF) from ${row.ip || 'an unknown address'} in the last ${b.windowMs / MINUTE} minutes`,
        detail: 'Someone may be probing other customers\' orders, the admin area, or sending forged forms.',
        last: row.last,
      });
    }
    const r = RULES.recentEvents;
    for (const [event, info] of Object.entries(r.events)) {
      const row = recent.get(event, now - r.windowMs);
      if (row.n > 0) {
        alerts.push({ level: info.level, title: `${info.title}: ${row.n} in the last 24 hours`, detail: `Filter the log for "${event}".`, last: row.last });
      }
    }
    return alerts.sort((x, y) => (x.level === y.level ? y.last - x.last : x.level === 'critical' ? -1 : 1));
  }

  return { current };
}

module.exports = { createAlerts, RULES };
