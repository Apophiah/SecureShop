'use strict';
/**
 * Product reviews (mounted at /reviews behind requireLogin + requireRole('customer')).
 *
 * One review per customer per product (UNIQUE constraint); posting again
 * updates it. Ratings are whole numbers 1-5 and comments are length-limited
 * plain text (EJS escapes them on output, SR-11). Reviews from customers who
 * paid for the product are shown as "Verified purchase".
 */
const express = require('express');
const v = require('../security/validate');

module.exports = function reviewRoutes({ db, audit }) {
  const router = express.Router();
  const getProduct = db.prepare('SELECT id, name FROM products WHERE id = ? AND active = 1');
  const upsert = db.prepare(
    `INSERT INTO product_reviews (product_id, user_id, rating, comment, created_at) VALUES (?, ?, ?, ?, ?)
     ON CONFLICT (product_id, user_id) DO UPDATE SET rating = excluded.rating, comment = excluded.comment, created_at = excluded.created_at`
  );

  router.post('/:productId', (req, res, next) => {
    const id = v.id(req.params.productId);
    const product = id && getProduct.get(id);
    if (!product) return next();
    const errors = [];
    const rating = v.intInRange(req.body.rating, errors, { field: 'Rating', min: 1, max: 5 });
    const comment = v.text(req.body.comment, errors, { field: 'Review', max: 1000 });
    if (errors.length) {
      req.session.flash = { type: 'error', text: errors[0] };
      return res.redirect(`/products/${id}#reviews`);
    }
    upsert.run(id, req.session.user.id, rating, comment, Date.now());
    audit.log('review_posted', { userId: req.session.user.id, ip: req.ip, details: { productId: id, rating } });
    req.session.flash = { type: 'success', text: 'Thank you! Your review has been saved.' };
    res.redirect(`/products/${id}#reviews`);
  });

  return router;
};
