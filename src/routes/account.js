'use strict';
/**
 * Logged-in user's own account: view profile, update name, change password,
 * delete account.
 *
 * Account deletion (data protection, Law No. 058/2021): personal data is
 * anonymised in one transaction, every session of the user is ended, and the
 * audit log is left untouched so its hash chain stays intact. Rules:
 *   - the current password is required (re-authentication),
 *   - administrators cannot delete themselves here (the shop must keep an admin),
 *   - deletion is refused while an order is paid or shipped (the delivery
 *     address is still needed); unpaid and failed orders are cancelled.
 * Order totals and items are kept as financial records, without name or address.
 */
const crypto = require('crypto');
const express = require('express');
const v = require('../security/validate');
const { checkPasswordPolicy, hashPassword, verifyPassword } = require('../security/passwords');
const { clearSessionHint } = require('../security/auth');

module.exports = function accountRoutes({ config, db, audit }) {
  const router = express.Router();
  const getUser = db.prepare('SELECT id, email, name, role, password_hash, created_at FROM users WHERE id = ?');
  const setName = db.prepare('UPDATE users SET name = ? WHERE id = ?');
  const setPassword = db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE id = ?');

  // Account deletion
  const ordersInProgress = db.prepare("SELECT COUNT(*) AS n FROM orders WHERE user_id = ? AND status IN ('paid', 'shipped')");
  const anonymiseUser = db.prepare(
    "UPDATE users SET email = ?, name = 'Deleted user', password_hash = ?, failed_logins = 0, locked_until = NULL, password_changed_at = ?, deleted_at = ? WHERE id = ?"
  );
  const cancelUnpaidOrders = db.prepare(
    "UPDATE orders SET status = 'cancelled', updated_at = ? WHERE user_id = ? AND status IN ('pending_payment', 'payment_failed')"
  );
  const anonymiseOrders = db.prepare("UPDATE orders SET shipping_name = 'Deleted user', shipping_address = '[removed]' WHERE user_id = ?");
  const deleteResets = db.prepare('DELETE FROM password_resets WHERE user_id = ?');
  const deletePending = db.prepare('DELETE FROM pending_registrations WHERE email = ?');
  const deleteSessions = db.prepare("DELETE FROM app_sessions WHERE json_extract(data, '$.user.id') = ?");

  function render(res, user, extra = {}) {
    res.render('account', { title: 'My account', user, errors: [], nameErrors: [], deleteErrors: [], ...extra });
  }

  router.get('/account', (req, res) => {
    render(res, getUser.get(req.session.user.id));
  });

  router.post('/account/profile', (req, res) => {
    const user = getUser.get(req.session.user.id); // SR-07: always the logged-in user's own record
    const nameErrors = [];
    const name = v.personName(req.body.name, nameErrors);
    if (nameErrors.length) return render(res.status(400), user, { nameErrors });
    setName.run(name, user.id);
    audit.log('profile_updated', { userId: user.id, ip: req.ip });
    req.session.flash = { type: 'success', text: 'Your name has been updated.' };
    res.redirect('/account');
  });

  router.post('/account/password', async (req, res, next) => {
    try {
      const user = getUser.get(req.session.user.id);
      const current = v.str(req.body.current);
      const password = v.str(req.body.password);
      const errors = [];
      if (!(await verifyPassword(current, user.password_hash))) errors.push('Your current password is not correct.');
      errors.push(...checkPasswordPolicy(password, user));
      if (password !== v.str(req.body.confirm)) errors.push('The two new passwords do not match.');
      if (current && current === password) errors.push('The new password must be different from the current one.');
      if (errors.length) {
        audit.log('password_change_failed', { userId: user.id, ip: req.ip });
        return render(res.status(400), user, { errors });
      }
      const now = Date.now();
      setPassword.run(await hashPassword(password, config.bcryptRounds), now, user.id);
      audit.log('password_changed', { userId: user.id, ip: req.ip });
      // Keep this session, end all other sessions, and issue a new session id.
      const sessionUser = { ...req.session.user, authAt: now + 1 };
      const cart = req.session.cart;
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.user = sessionUser;
        if (cart) req.session.cart = cart;
        req.session.flash = { type: 'success', text: 'Your password has been changed.' };
        req.session.save(() => res.redirect('/account'));
      });
    } catch (err) {
      next(err);
    }
  });

  router.post('/account/delete', async (req, res, next) => {
    try {
      const user = getUser.get(req.session.user.id);
      let refusal = null;
      let reason = null;
      if (user.role !== 'customer') {
        refusal = 'Administrator accounts cannot be deleted from this page.';
        reason = 'admin';
      } else if (!(await verifyPassword(v.str(req.body.current), user.password_hash))) {
        refusal = 'Your password is not correct.';
        reason = 'wrong_password';
      } else if (ordersInProgress.get(user.id).n > 0) {
        refusal = 'You have orders that are paid or on their way. You can delete your account once they have been delivered or cancelled.';
        reason = 'orders_in_progress';
      }
      if (refusal) {
        audit.log('account_delete_refused', { userId: user.id, ip: req.ip, details: { reason } });
        return render(res.status(400), user, { deleteErrors: [refusal] });
      }

      // A hash of random bytes nobody knows: no password can ever match it.
      const unusableHash = await hashPassword(crypto.randomBytes(32).toString('hex'), config.bcryptRounds);
      const now = Date.now();
      db.transaction(() => {
        cancelUnpaidOrders.run(now, user.id);
        anonymiseOrders.run(user.id);
        deleteResets.run(user.id);
        deletePending.run(user.email);
        anonymiseUser.run(`deleted-${user.id}@invalid`, unusableHash, now, now, user.id);
        deleteSessions.run(user.id); // every device, including this one
        audit.log('account_deleted', { userId: user.id, ip: req.ip }); // appended; nothing is removed
      })();

      req.session.destroy(() => {
        res.clearCookie('ssid', { httpOnly: true, secure: true, sameSite: 'strict' });
        clearSessionHint(res);
        Object.assign(res.locals, { currentUser: null, cartCount: 0 });
        res.render('error', {
          title: 'Account deleted',
          message: 'Your account has been deleted and your personal details have been removed. Thank you for shopping with SecureShop.',
        });
      });
    } catch (err) {
      next(err);
    }
  });

  return router;
};
