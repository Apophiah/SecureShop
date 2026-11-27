'use strict';
/**
 * Sandbox payment gateway client (SR-14).
 *
 * SecureShop never sees or stores card numbers: the customer types card
 * details on the gateway's own page, and the shop only receives a payment
 * reference and a status. The status comes back signed with an HMAC using a
 * secret shared with the gateway, and the shop double-checks it by asking the
 * gateway directly (getStatus) before marking an order as paid.
 *
 * Here the "gateway" is simulated inside the same process (see
 * routes/gateway.js) so the project runs offline. In a real deployment these
 * functions would call a provider's sandbox API (for example Stripe test mode
 * or a mobile-money sandbox) and the gateway tables would not exist locally.
 */
const crypto = require('crypto');

function createPayments({ db, config }) {
  const insert = db.prepare("INSERT INTO gateway_sessions (ref, amount, currency, status, created_at) VALUES (?, ?, ?, 'open', ?)");
  const get = db.prepare('SELECT ref, amount, currency, status FROM gateway_sessions WHERE ref = ?');
  const setStatus = db.prepare("UPDATE gateway_sessions SET status = ? WHERE ref = ? AND status = 'open'");

  function newReference() {
    return 'pay_' + crypto.randomBytes(12).toString('hex');
  }

  function sign(ref, status, amount) {
    return crypto.createHmac('sha256', config.paymentSecret).update(`${ref}|${status}|${amount}`).digest('hex');
  }

  function verifySignature(ref, status, amount, signature) {
    if (typeof signature !== 'string' || !/^[a-f0-9]{64}$/.test(signature)) return false;
    const expected = Buffer.from(sign(ref, status, amount), 'hex');
    return crypto.timingSafeEqual(expected, Buffer.from(signature, 'hex'));
  }

  return {
    newReference,
    sign,
    verifySignature,
    createSession: (ref, amount) => insert.run(ref, amount, config.currency, Date.now()),
    getSession: (ref) => get.get(ref),
    completeSession: (ref, status) => setStatus.run(status, ref).changes === 1,
  };
}

module.exports = { createPayments };
