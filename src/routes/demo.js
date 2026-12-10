'use strict';
/**
 * Routes that exist only in the public online demo (config.demo).
 *
 * "Try the demo" creates a separate temporary customer for each visitor, so
 * visitors cannot see each other's orders (SR-07 still applies) and no shared
 * password is published. Sign-up and password reset are switched off because
 * the demo cannot send email and should not collect personal details.
 */
const crypto = require('crypto');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { hashPassword } = require('../security/passwords');
const { setSessionHint } = require('../security/auth');

module.exports = function demoRoutes({ config, db, audit }) {
  const router = express.Router();
  const insertUser = db.prepare(
    "INSERT INTO users (email, name, password_hash, role, password_changed_at, created_at) VALUES (?, 'Demo Customer', ?, 'customer', ?, ?)"
  );
  const limiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: config.loginRateLimit,
    standardHeaders: 'draft-8',
    legacyHeaders: false,
    handler: (req, res) => {
      audit.log('rate_limited', { ip: req.ip, details: { path: req.path } });
      res.status(429).render('error', { title: 'Too many attempts', message: 'Please wait 15 minutes and try again.' });
    },
  });

  router.get('/login', (req, res) => {
    if (req.session.user) return res.redirect('/');
    res.render('demo-login', { title: 'Try the demo' });
  });

  router.post('/demo-login', limiter, async (req, res, next) => {
    try {
      if (req.session.user) return res.redirect('/');
      // The password is random and never shown: only this session can use the account.
      const hash = await hashPassword(crypto.randomBytes(24).toString('base64url'), config.bcryptRounds);
      const email = `demo-${crypto.randomBytes(8).toString('hex')}@secureshop.local`;
      const created = Date.now() - 1000;
      const id = Number(insertUser.run(email, hash, created, created).lastInsertRowid);
      const cart = req.session.cart;
      // SR-05: new session id after login prevents session fixation.
      req.session.regenerate((err) => {
        if (err) return next(err);
        req.session.user = { id, role: 'customer', name: 'Demo Customer', email, authAt: Date.now() };
        if (cart) req.session.cart = cart;
        req.session.flash = { type: 'success', text: 'You are using a temporary demo account. Add a product to the cart to try the checkout.' };
        audit.log('demo_login', { userId: id, ip: req.ip });
        setSessionHint(res);
        req.session.save(() => res.redirect('/'));
      });
    } catch (err) {
      next(err);
    }
  });

  // Not available in the demo. "Try the demo" replaces them.
  router.all(['/login', '/register', '/register/check-email', '/forgot-password'], (req, res) => {
    req.session.flash = { type: 'info', text: 'Accounts are switched off in this online demo. Use the button below.' };
    res.redirect('/login');
  });

  return router;
};
