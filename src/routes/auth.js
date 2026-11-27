'use strict';
/**
 * Authentication: register (with email confirmation), log in, log out,
 * forgotten password, reset.
 *
 * SR-01 bcrypt hashes        SR-02 password policy
 * SR-03 rate limit + lockout SR-05 session regenerated on login
 * SR-15 generic messages     SR-16 every security event is audited
 *
 * No account enumeration: login, password reset AND registration give the
 * same answer whether or not an email is registered. Registration does this by
 * creating the account only after the emailed confirmation link is used.
 *
 * Audit privacy: emails are never written to the audit log. Known accounts
 * are identified by user id; unknown emails only by a keyed fingerprint.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const v = require('../security/validate');
const { checkPasswordPolicy, hashPassword, verifyPassword, DUMMY_HASH } = require('../security/passwords');
const { createEmailFingerprint } = require('../security/audit');
const { setSessionHint, clearSessionHint } = require('../security/auth');

const GENERIC_LOGIN_ERROR = 'Invalid email or password.';
const LINK_MINUTES = 30; // reset and confirmation links

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}

function safeReturnTo(url) {
  // Only allow local paths, never "//evil.com" or absolute URLs (open redirect).
  return typeof url === 'string' && url.startsWith('/') && !url.startsWith('//') && !url.startsWith('/\\') ? url : null;
}

const TOKEN_RE = /^[a-f0-9]{64}$/;

module.exports = function authRoutes({ config, db, audit, logger }) {
  const router = express.Router();
  const fingerprint = createEmailFingerprint(config.sessionSecret);
  const baseUrl = `https://${config.host}:${config.httpsPort}`;

  const limiter = (limit, message) =>
    rateLimit({
      windowMs: 15 * 60 * 1000,
      limit,
      standardHeaders: 'draft-8',
      legacyHeaders: false,
      handler: (req, res) => {
        audit.log('rate_limited', { ip: req.ip, details: { path: req.path } });
        res.status(429).render('error', { title: 'Too many attempts', message });
      },
    });
  const loginLimiter = limiter(config.loginRateLimit, 'Too many login attempts from your network. Please wait 15 minutes and try again.');
  const accountLimiter = limiter(Math.max(5, Math.floor(config.loginRateLimit / 2)), 'Too many requests. Please wait 15 minutes and try again.');

  // Any account, including deleted ones (their anonymised address is still taken).
  const findAnyByEmail = db.prepare('SELECT * FROM users WHERE email = ?');
  // Accounts that can log in or reset a password.
  const findActiveByEmail = db.prepare('SELECT * FROM users WHERE email = ? AND deleted_at IS NULL');
  const insertUser = db.prepare(
    "INSERT INTO users (email, name, password_hash, role, password_changed_at, created_at) VALUES (?, ?, ?, 'customer', ?, ?)"
  );
  const recordFailure = db.prepare('UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?');
  const lockAccount = db.prepare('UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?');
  const clearFailures = db.prepare('UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?');
  const insertReset = db.prepare('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?, ?, ?)');
  const findReset = db.prepare('SELECT * FROM password_resets WHERE token_hash = ? AND used = 0 AND expires_at > ?');
  const useResets = db.prepare('UPDATE password_resets SET used = 1 WHERE user_id = ?');
  const setPassword = db.prepare(
    'UPDATE users SET password_hash = ?, password_changed_at = ?, failed_logins = 0, locked_until = NULL WHERE id = ?'
  );
  const insertPending = db.prepare(
    'INSERT INTO pending_registrations (email, name, password_hash, token_hash, expires_at) VALUES (?, ?, ?, ?, ?)'
  );
  const findPending = db.prepare('SELECT * FROM pending_registrations WHERE token_hash = ? AND expires_at > ?');
  const deletePendingForEmail = db.prepare('DELETE FROM pending_registrations WHERE email = ?');
  const purgePending = db.prepare('DELETE FROM pending_registrations WHERE expires_at <= ?');

  /**
   * Development "email": written to logs/outbox.log instead of being sent.
   * In production this would go through an email provider.
   */
  function sendEmail(to, subject, body) {
    fs.appendFileSync(
      path.join(config.logDir, 'outbox.log'),
      `${new Date().toISOString()} To: ${to} | Subject: ${subject} | ${body}\n`,
      { mode: 0o600 }
    );
  }

  // ---------------------------------------------------------------- register
  router.get('/register', (req, res) => {
    if (req.session.user) return res.redirect('/');
    res.render('register', { title: 'Create account', errors: [], values: {} });
  });

  router.post('/register', accountLimiter, async (req, res, next) => {
    try {
      const errors = [];
      const name = v.personName(req.body.name, errors);
      const email = v.email(req.body.email, errors);
      const password = v.str(req.body.password);
      const confirm = v.str(req.body.confirm);
      errors.push(...checkPasswordPolicy(password, { email, name }));
      if (password !== confirm) errors.push('The two passwords do not match.');
      // These errors depend only on what was typed, never on whether the
      // email is registered, so showing them reveals nothing.
      if (errors.length) {
        return res.status(400).render('register', { title: 'Create account', errors, values: { name, email } });
      }

      // Hash in both branches so the response time does not reveal which one ran.
      const hash = await hashPassword(password, config.bcryptRounds);
      const now = Date.now();
      purgePending.run(now);
      const existing = findAnyByEmail.get(email);

      if (existing) {
        // Tell the owner of the address, not the person filling in the form.
        if (!existing.deleted_at) {
          sendEmail(email, 'You already have a SecureShop account',
            `Someone, hopefully you, tried to create a new account with this email address, but you already have one. Log in at ${baseUrl}/login or reset your password at ${baseUrl}/forgot-password. If this was not you, you can ignore this message.`);
        }
        audit.log('registration_existing_email', { userId: existing.id, ip: req.ip });
      } else {
        const token = crypto.randomBytes(32).toString('hex');
        db.transaction(() => {
          deletePendingForEmail.run(email); // only the newest link works
          insertPending.run(email, name, hash, sha256(token), now + LINK_MINUTES * 60 * 1000);
        })();
        sendEmail(email, 'Confirm your SecureShop account',
          `Link (valid ${LINK_MINUTES} min): ${baseUrl}/confirm-email/${token} If you did not sign up, ignore this message and no account will be created.`);
        audit.log('registration_requested', { ip: req.ip, details: { emailFingerprint: fingerprint(email) } });
      }
      // Identical answer in both cases.
      res.redirect('/register/check-email');
    } catch (err) {
      next(err);
    }
  });

  router.get('/register/check-email', (req, res) => {
    res.render('register-sent', { title: 'Check your email' });
  });

  function validPending(token) {
    if (typeof token !== 'string' || !TOKEN_RE.test(token)) return null;
    return findPending.get(sha256(token), Date.now()) || null;
  }

  function linkExpired(res) {
    return res.status(400).render('error', {
      title: 'Link expired',
      message: 'This confirmation link is invalid or has expired. Please sign up again.',
    });
  }

  // GET only shows a button; the account is created by the POST. This stops
  // email link scanners that "click" every link from confirming sign-ups.
  router.get('/confirm-email/:token', (req, res) => {
    const pending = validPending(req.params.token);
    if (!pending) return linkExpired(res);
    res.render('confirm-email', { title: 'Confirm your account', token: req.params.token, email: pending.email });
  });

  router.post('/confirm-email/:token', accountLimiter, (req, res) => {
    const pending = validPending(req.params.token);
    if (!pending) return linkExpired(res);

    // The link proves control of the inbox, so it is safe to tell this
    // person if the address was registered in the meantime.
    const userId = db.transaction(() => {
      deletePendingForEmail.run(pending.email);
      if (findAnyByEmail.get(pending.email)) return null;
      const now = Date.now();
      return Number(insertUser.run(pending.email, pending.name, pending.password_hash, now, now).lastInsertRowid);
    })();

    if (!userId) {
      req.session.flash = { type: 'info', text: 'An account with this email already exists. Please log in.' };
      return res.redirect('/login');
    }
    audit.log('register', { userId, ip: req.ip });
    req.session.flash = { type: 'success', text: 'Your account is ready. You can now log in.' };
    res.redirect('/login');
  });

  // ------------------------------------------------------------------- login
  router.get('/login', (req, res) => {
    if (req.session.user) return res.redirect('/');
    res.render('login', { title: 'Log in', error: null, email: '' });
  });

  router.post('/login', loginLimiter, async (req, res, next) => {
    try {
      const email = v.str(req.body.email).trim().toLowerCase().slice(0, 254);
      const password = v.str(req.body.password).slice(0, 200);
      const now = Date.now();
      const user = email ? findActiveByEmail.get(email) : undefined;

      const fail = (message = GENERIC_LOGIN_ERROR) =>
        res.status(401).render('login', { title: 'Log in', error: message, email });

      if (user && user.locked_until && user.locked_until > now) {
        audit.log('login_blocked_locked', { userId: user.id, ip: req.ip });
        return fail(`Too many failed attempts. This account is locked for ${config.lockoutMinutes} minutes.`);
      }

      // Always run bcrypt, even for unknown emails, so timing does not reveal
      // which accounts exist.
      const ok = await verifyPassword(password, user ? user.password_hash : DUMMY_HASH);

      if (!user || !ok) {
        if (user) {
          recordFailure.run(user.id);
          if (user.failed_logins + 1 >= config.maxFailedLogins) {
            lockAccount.run(now + config.lockoutMinutes * 60 * 1000, user.id);
            audit.log('account_locked', { userId: user.id, ip: req.ip });
          }
          audit.log('login_failed', { userId: user.id, ip: req.ip });
        } else {
          // Unknown email: never store what was typed (it may even be a password).
          audit.log('login_failed', { ip: req.ip, details: email ? { emailFingerprint: fingerprint(email) } : {} });
        }
        return fail();
      }

      if (user.role === 'admin') {
        // Right password, but administrators also need their authenticator
        // code (ADR-15). No user is put in the session yet, and the failure
        // counter is cleared only after the second step succeeds.
        return req.session.regenerate((err) => {
          if (err) return next(err);
          req.session.mfaPending = { userId: user.id, since: Date.now(), attempts: 0 };
          audit.log('login_password_ok', { userId: user.id, ip: req.ip });
          req.session.save(() => res.redirect(user.totp_secret ? '/login/2fa' : '/login/2fa/setup'));
        });
      }

      clearFailures.run(user.id);
      const cart = req.session.cart;
      const returnTo = safeReturnTo(req.session.returnTo);
      // SR-05: new session id after login prevents session fixation.
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.user = { id: user.id, role: user.role, name: user.name, email: user.email, authAt: Date.now() };
        if (cart) req.session.cart = cart;
        audit.log('login_success', { userId: user.id, ip: req.ip });
        setSessionHint(res); // lets us say "your session expired" later
        req.session.save(() => res.redirect(user.role === 'admin' ? '/admin' : returnTo || '/'));
      });
    } catch (err) {
      next(err);
    }
  });

  // ------------------------------------------------------------------ logout
  router.post('/logout', (req, res) => {
    const userId = req.session.user && req.session.user.id;
    if (userId) audit.log('logout', { userId, ip: req.ip });
    req.session.destroy(() => {
      res.clearCookie('ssid', { httpOnly: true, secure: true, sameSite: 'strict' });
      clearSessionHint(res); // a deliberate logout is not an expired session
      res.redirect('/');
    });
  });

  // ------------------------------------------------------- forgot / reset
  router.get('/forgot-password', (req, res) => {
    res.render('forgot', { title: 'Reset password', sent: false });
  });

  router.post('/forgot-password', accountLimiter, (req, res) => {
    const errors = [];
    const email = v.email(req.body.email, errors);
    const user = errors.length ? null : findActiveByEmail.get(email);
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      insertReset.run(user.id, sha256(token), Date.now() + LINK_MINUTES * 60 * 1000); // stored hashed
      sendEmail(email, 'Reset your SecureShop password', `Link (valid ${LINK_MINUTES} min): ${baseUrl}/reset-password/${token}`);
      audit.log('password_reset_requested', { userId: user.id, ip: req.ip });
      logger.info('Password reset email written to logs/outbox.log');
    }
    // Same answer whether or not the account exists (no user enumeration).
    res.render('forgot', { title: 'Reset password', sent: true });
  });

  function validResetToken(token) {
    if (typeof token !== 'string' || !TOKEN_RE.test(token)) return null;
    return findReset.get(sha256(token), Date.now()) || null;
  }

  router.get('/reset-password/:token', (req, res) => {
    const reset = validResetToken(req.params.token);
    if (!reset) {
      return res.status(400).render('error', { title: 'Link expired', message: 'This reset link is invalid or has expired. Please request a new one.' });
    }
    res.render('reset', { title: 'Choose a new password', token: req.params.token, errors: [] });
  });

  router.post('/reset-password/:token', accountLimiter, async (req, res, next) => {
    try {
      const reset = validResetToken(req.params.token);
      if (!reset) {
        return res.status(400).render('error', { title: 'Link expired', message: 'This reset link is invalid or has expired. Please request a new one.' });
      }
      const user = db.prepare('SELECT id, email, name FROM users WHERE id = ? AND deleted_at IS NULL').get(reset.user_id);
      if (!user) {
        return res.status(400).render('error', { title: 'Link expired', message: 'This reset link is invalid or has expired. Please request a new one.' });
      }
      const password = v.str(req.body.password);
      const errors = checkPasswordPolicy(password, user);
      if (password !== v.str(req.body.confirm)) errors.push('The two passwords do not match.');
      if (errors.length) {
        return res.status(400).render('reset', { title: 'Choose a new password', token: req.params.token, errors });
      }
      const hash = await hashPassword(password, config.bcryptRounds);
      db.transaction(() => {
        setPassword.run(hash, Date.now(), user.id); // also ends all existing sessions (see loadUser)
        useResets.run(user.id); // single use: every outstanding link is invalidated
      })();
      audit.log('password_reset_completed', { userId: user.id, ip: req.ip });
      req.session.flash = { type: 'success', text: 'Your password has been changed. Please log in.' };
      res.redirect('/login');
    } catch (err) {
      next(err);
    }
  });

  return router;
};
