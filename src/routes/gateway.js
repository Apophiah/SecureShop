'use strict';
/**
 * SIMULATED third-party sandbox payment gateway (SR-14).
 *
 * This stands in for an external provider's hosted payment page so the
 * project can be demonstrated offline. Card details are checked against fixed
 * test numbers and then thrown away: they are never written to the database
 * or to any log. Only "succeeded" / "declined" is passed back to the shop,
 * signed with HMAC-SHA256.
 *
 * Test cards:  4242 4242 4242 4242 -> succeeds
 *              4000 0000 0000 0002 -> declined
 */
const express = require('express');
const v = require('../security/validate');
const { createPayments } = require('../payments');

const SUCCESS_CARD = '4242424242424242';

module.exports = function gatewayRoutes({ config, db }) {
  const router = express.Router();
  const payments = createPayments({ db, config });

  function openSession(ref) {
    if (!/^pay_[a-f0-9]{24}$/.test(ref)) return null;
    const s = payments.getSession(ref);
    return s && s.status === 'open' ? s : null;
  }

  router.get('/sandbox-gateway/pay/:ref', (req, res, next) => {
    const session = openSession(req.params.ref);
    if (!session) return next();
    res.render('gateway', { title: 'Sandbox payment', session, error: null });
  });

  router.post('/sandbox-gateway/pay/:ref', (req, res, next) => {
    const session = openSession(req.params.ref);
    if (!session) return next();

    const card = v.str(req.body.card_number).replace(/[\s-]/g, '');
    const expiry = v.str(req.body.expiry).trim();
    const cvc = v.str(req.body.cvc).trim();
    if (!/^\d{13,19}$/.test(card) || !/^(0[1-9]|1[0-2])\/\d{2}$/.test(expiry) || !/^\d{3,4}$/.test(cvc)) {
      return res.status(400).render('gateway', { title: 'Sandbox payment', session, error: 'Please enter a valid test card number, expiry (MM/YY) and CVC.' });
    }
    const status = card === SUCCESS_CARD ? 'succeeded' : 'declined';
    payments.completeSession(session.ref, status);
    // card, expiry and cvc go out of scope here and are never stored or logged.

    const sig = payments.sign(session.ref, status, session.amount);
    const query = new URLSearchParams({ ref: session.ref, status, sig });
    res.redirect(`/payment/return?${query}`);
  });

  return router;
};
