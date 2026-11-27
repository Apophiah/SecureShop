'use strict';
/**
 * Second login step for administrators: authenticator-app code (TOTP) or a
 * one-time recovery code. ADR-15, threat T-08.
 *
 * After a correct password, an admin's session holds only `mfaPending`
 * (not `user`), so requireRole('admin') still refuses every admin page.
 * The full session is created here, with a new session id, only after a
 * correct code. Admins without 2FA must set it up first.
 *
 * - Pending logins expire after 5 minutes; 5 wrong codes end them.
 * - Wrong codes count towards the account lockout (SR-03), so a stolen
 *   password does not allow unlimited code guessing.
 * - A code is accepted once (replay protection); recovery codes work once.
 * - Existing 2FA can NOT be replaced from here: an attacker who only knows
 *   the password cannot enrol their own authenticator. Lost devices are
 *   handled by a recovery code or `npm run reset-2fa` on the server.
 */
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const v = require('../security/validate');
const totp = require('../security/totp');
const { setSessionHint } = require('../security/auth');
const { getToken } = require('../security/csrf');

const PENDING_MS = 5 * 60 * 1000;
const MAX_ATTEMPTS = 5;

module.exports = function mfaRoutes({ config, db, audit }) {
  const router = express.Router();
  const box = totp.createSecretBox(config.sessionSecret);

  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: config.loginRateLimit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (req, res) => {
      audit.log('rate_limited', { ip: req.ip, details: { path: req.path } });
      res.status(429).render('error', { title: 'Too many attempts', message: 'Too many attempts from your network. Please wait 15 minutes and try again.' });
    },
  });

  const getUser = db.prepare("SELECT * FROM users WHERE id = ? AND role = 'admin' AND deleted_at IS NULL");
  const setLastStep = db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?');
  const recordFailure = db.prepare('UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?');
  const lockAccount = db.prepare('UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?');
  const clearFailures = db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?');
  const enrol = db.prepare('UPDATE users SET totp_secret = ?, totp_last_step = ? WHERE id = ? AND totp_secret IS NULL');
  const deleteCodes = db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?');
  const insertCode = db.prepare('INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES (?, ?)');
  const useCode = db.prepare('UPDATE mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL');
  const codesLeft = db.prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL');

  /** The pending login and its admin, or null (and the pending state is cleared). */
  function pendingLogin(req) {
    const p = req.session.mfaPending;
    const user = p && Date.now() - p.since <= PENDING_MS ? getUser.get(p.userId) : null;
    if (!user || (user.locked_until && user.locked_until > Date.now())) {
      delete req.session.mfaPending;
      return null;
    }
    return { p, user };
  }

  function startAgain(req, res, text = 'Your login timed out. Please enter your email and password again.') {
    req.session.flash = { type: 'info', text };
    res.redirect('/login');
  }

  /** A wrong code: counts towards the lockout; too many ends the pending login. */
  function wrongCode(req, res, { p, user }, view, locals) {
    const now = Date.now();
    recordFailure.run(user.id);
    let locked = false;
    if (user.failed_logins + 1 >= config.maxFailedLogins) {
      lockAccount.run(now + config.lockoutMinutes * 60 * 1000, user.id);
      audit.log('account_locked', { userId: user.id, ip: req.ip });
      locked = true;
    }
    audit.log('mfa_failed', { userId: user.id, ip: req.ip, details: { step: view === 'mfa-setup' ? 'setup' : 'login' } });
    p.attempts = (p.attempts || 0) + 1;
    if (locked || p.attempts >= MAX_ATTEMPTS) {
      delete req.session.mfaPending;
      return startAgain(req, res, locked
        ? `Too many failed attempts. This account is locked for ${config.lockoutMinutes} minutes.`
        : 'Too many wrong codes. Please log in again.');
    }
    return res.status(401).render(view, { ...locals, error: 'That code is not correct. Check the time on your phone and try the newest code.' });
  }

  /** Creates the real session (new id) once the second factor is verified. */
  function finishLogin(req, res, next, user, method, respond) {
    clearFailures.run(user.id);
    req.session.regenerate((err) => {
      if (err) return next(err);
      req.session.user = { id: user.id, role: user.role, name: user.name, email: user.email, authAt: Date.now(), mfa: true };
      audit.log('login_success', { userId: user.id, ip: req.ip, details: { mfa: method } });
      setSessionHint(res);
      res.locals.currentUser = req.session.user;
      res.locals.csrfToken = getToken(req); // the old session's token is gone
      req.session.save(() => respond());
    });
  }

  // ------------------------------------------------------------ verify code
  router.get('/login/2fa', (req, res) => {
    const pending = pendingLogin(req);
    if (!pending) return startAgain(req, res);
    if (!pending.user.totp_secret) return res.redirect('/login/2fa/setup');
    res.render('mfa-verify', { title: 'Two-factor authentication', error: null });
  });

  router.post('/login/2fa', limiter, (req, res, next) => {
    const pending = pendingLogin(req);
    if (!pending) return startAgain(req, res);
    const { user } = pending;
    if (!user.totp_secret) return res.redirect('/login/2fa/setup');

    const input = v.str(req.body.code).trim().slice(0, 40);
    const digits = input.replace(/\s/g, '');
    let method = null;
    if (/^\d{6}$/.test(digits)) {
      const secret = box.open(user.totp_secret);
      const step = secret && totp.verifyTotp(secret, digits, { lastStep: user.totp_last_step });
      // "AND totp_last_step < ?" also stops two simultaneous requests using one code.
      if (step && setLastStep.run(step, user.id, step).changes === 1) method = 'totp';
    } else {
      const code = totp.normaliseRecoveryCode(input);
      if (totp.RECOVERY_RE.test(code) && useCode.run(Date.now(), user.id, totp.hashRecoveryCode(code)).changes === 1) {
        method = 'recovery_code';
        audit.log('mfa_recovery_code_used', { userId: user.id, ip: req.ip, details: { codesLeft: codesLeft.get(user.id).n } });
      }
    }
    if (!method) return wrongCode(req, res, pending, 'mfa-verify', { title: 'Two-factor authentication' });

    finishLogin(req, res, next, user, method, () => {
      if (method === 'recovery_code') {
        req.session.flash = { type: 'info', text: `You used a recovery code. ${codesLeft.get(user.id).n} recovery codes are left.` };
      }
      res.redirect('/admin');
    });
  });

  // ------------------------------------------------------------------ setup
  function setupLocals(p, user) {
    const secret = totp.base32Decode(p.setupSecret);
    return { title: 'Set up two-factor authentication', secret: totp.formatSecret(secret), uri: totp.otpauthUri(secret, user.email) };
  }

  router.get('/login/2fa/setup', (req, res) => {
    const pending = pendingLogin(req);
    if (!pending) return startAgain(req, res);
    const { p, user } = pending;
    if (user.totp_secret) return res.redirect('/login/2fa'); // never replace existing 2FA here
    p.setupSecret = p.setupSecret || totp.base32Encode(totp.newSecret()); // kept in the session until confirmed
    res.render('mfa-setup', { ...setupLocals(p, user), error: null });
  });

  router.post('/login/2fa/setup', limiter, (req, res, next) => {
    const pending = pendingLogin(req);
    if (!pending) return startAgain(req, res);
    const { p, user } = pending;
    if (user.totp_secret) return res.redirect('/login/2fa');
    if (!p.setupSecret) return res.redirect('/login/2fa/setup');

    const secret = totp.base32Decode(p.setupSecret);
    const step = totp.verifyTotp(secret, v.str(req.body.code).replace(/\s/g, ''));
    if (!step) return wrongCode(req, res, pending, 'mfa-setup', setupLocals(p, user));

    const codes = totp.newRecoveryCodes();
    const enrolled = db.transaction(() => {
      if (enrol.run(box.seal(secret), step, user.id).changes !== 1) return false;
      deleteCodes.run(user.id);
      for (const c of codes) insertCode.run(user.id, totp.hashRecoveryCode(c));
      audit.log('mfa_enrolled', { userId: user.id, ip: req.ip });
      return true;
    })();
    if (!enrolled) return res.redirect('/login/2fa');

    finishLogin(req, res, next, user, 'totp', () => {
      res.set('Cache-Control', 'no-store'); // the codes must not stay in the browser cache
      res.render('mfa-recovery-codes', { title: 'Save your recovery codes', codes });
    });
  });

  return router;
};
