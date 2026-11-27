'use strict';
/**
 * Cart, checkout, payment return and order history (customers).
 *
 * SR-07 ownership: orders are always queried with "AND user_id = ?".
 * SR-13 prices:    the cart stores only product ids and quantities; every
 *                  price and total is read from the database on the server.
 *                  Any "price" sent by the browser is ignored.
 * SR-14 payment:   handled by the sandbox gateway; a failed or unverified
 *                  payment never confirms an order (fail-safe default).
 */
const express = require('express');
const v = require('../security/validate');
const { createPayments } = require('../payments');

const MAX_QTY = 20;

module.exports = function orderRoutes({ config, db, audit }) {
  const router = express.Router();
  const payments = createPayments({ db, config });

  const getProduct = db.prepare('SELECT id, name, price, stock, image FROM products WHERE id = ? AND active = 1');
  const insertOrder = db.prepare(
    "INSERT INTO orders (user_id, status, total, payment_ref, shipping_name, shipping_address, created_at, updated_at) VALUES (?, 'pending_payment', ?, ?, ?, ?, ?, ?)"
  );
  const insertItem = db.prepare('INSERT INTO order_items (order_id, product_id, name, unit_price, quantity) VALUES (?, ?, ?, ?, ?)');
  const ownOrders = db.prepare('SELECT id, status, total, created_at FROM orders WHERE user_id = ? ORDER BY id DESC');
  const ownOrder = db.prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?');
  const orderExists = db.prepare('SELECT user_id FROM orders WHERE id = ?');
  const orderByRef = db.prepare('SELECT * FROM orders WHERE payment_ref = ? AND user_id = ?');
  const orderItems = db.prepare('SELECT product_id, name, unit_price, quantity FROM order_items WHERE order_id = ?');
  const setOrderStatus = db.prepare('UPDATE orders SET status = ?, updated_at = ? WHERE id = ?');
  const setOrderRef = db.prepare("UPDATE orders SET payment_ref = ?, status = 'pending_payment', updated_at = ? WHERE id = ?");
  const takeStock = db.prepare('UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?');

  /** Builds cart lines from the database (the only source of prices). */
  function cartLines(cart = {}) {
    const lines = [];
    for (const [key, qty] of Object.entries(cart)) {
      const product = getProduct.get(Number(key));
      if (!product) continue; // product removed or deactivated
      const quantity = Math.min(qty, product.stock, MAX_QTY);
      if (quantity > 0) lines.push({ ...product, quantity, lineTotal: product.price * quantity });
    }
    return { lines, total: lines.reduce((sum, l) => sum + l.lineTotal, 0) };
  }

  // -------------------------------------------------------------------- cart
  router.get('/cart', (req, res) => {
    const { lines, total } = cartLines(req.session.cart);
    res.render('cart', { title: 'Your cart', lines, total });
  });

  router.post('/cart/add', (req, res) => {
    const errors = [];
    const productId = v.id(req.body.product_id);
    const quantity = v.intInRange(req.body.quantity ?? '1', errors, { field: 'Quantity', min: 1, max: MAX_QTY });
    const product = productId && getProduct.get(productId);
    if (!product || errors.length) {
      req.session.flash = { type: 'error', text: errors[0] || 'That product is not available.' };
      return res.redirect('/');
    }
    const cart = (req.session.cart = req.session.cart || {});
    const newQty = Math.min((cart[product.id] || 0) + quantity, product.stock, MAX_QTY);
    if (newQty <= 0) {
      req.session.flash = { type: 'error', text: `${product.name} is out of stock.` };
      return res.redirect(`/products/${product.id}`);
    }
    cart[product.id] = newQty;
    if (req.body.buy_now === '1') return res.redirect('/checkout'); // "Buy now" skips the cart page
    req.session.flash = { type: 'success', text: `${product.name} added to your cart.` };
    res.redirect('/cart');
  });

  router.post('/cart/update', (req, res) => {
    const errors = [];
    const productId = v.id(req.body.product_id);
    const quantity = v.intInRange(req.body.quantity, errors, { field: 'Quantity', min: 0, max: MAX_QTY });
    const cart = req.session.cart || {};
    if (!productId || errors.length) {
      req.session.flash = { type: 'error', text: errors[0] || 'Invalid product.' };
    } else if (quantity === 0) {
      delete cart[productId];
    } else if (cart[productId]) {
      const product = getProduct.get(productId);
      if (product) cart[productId] = Math.min(quantity, product.stock); // never more than stock
      else delete cart[productId];
    }
    req.session.cart = cart;
    res.redirect('/cart');
  });

  // ---------------------------------------------------------------- checkout
  router.get('/checkout', (req, res) => {
    const { lines, total } = cartLines(req.session.cart);
    if (!lines.length) return res.redirect('/cart');
    res.render('checkout', { title: 'Checkout', lines, total, errors: [], values: { shipping_name: req.session.user.name } });
  });

  router.post('/checkout', (req, res) => {
    const { lines, total } = cartLines(req.session.cart);
    if (!lines.length) return res.redirect('/cart');

    const errors = [];
    const shippingName = v.personName(req.body.shipping_name, errors);
    const address = v.text(req.body.shipping_address, errors, { field: 'Delivery address', min: 10, max: 300 });
    if (errors.length) {
      return res.status(400).render('checkout', {
        title: 'Checkout', lines, total, errors, values: { shipping_name: shippingName, shipping_address: address },
      });
    }

    const ref = payments.newReference();
    const now = Date.now();
    const orderId = db.transaction(() => {
      const info = insertOrder.run(req.session.user.id, total, ref, shippingName, address, now, now);
      const id = Number(info.lastInsertRowid);
      for (const l of lines) insertItem.run(id, l.id, l.name, l.price, l.quantity);
      payments.createSession(ref, total);
      return id;
    })();

    audit.log('order_created', { userId: req.session.user.id, ip: req.ip, details: { orderId, total } });
    req.session.cart = {};
    res.redirect(`/sandbox-gateway/pay/${ref}`);
  });

  // Retry payment for an unpaid order (new payment reference each time).
  router.post('/orders/:id/pay', (req, res, next) => {
    const id = v.id(req.params.id);
    const order = id && ownOrder.get(id, req.session.user.id);
    if (!order) return next();
    if (!['pending_payment', 'payment_failed'].includes(order.status)) return res.redirect(`/orders/${order.id}`);
    const ref = payments.newReference();
    db.transaction(() => {
      setOrderRef.run(ref, Date.now(), order.id);
      payments.createSession(ref, order.total);
    })();
    res.redirect(`/sandbox-gateway/pay/${ref}`);
  });

  // ---------------------------------------------- return from payment gateway
  router.get('/payment/return', (req, res, next) => {
    const ref = v.str(req.query.ref);
    const status = v.str(req.query.status);
    const sig = v.str(req.query.sig);
    const order = /^pay_[a-f0-9]{24}$/.test(ref) ? orderByRef.get(ref, req.session.user.id) : null;
    if (!order) return next();

    const userId = req.session.user.id;
    const signatureOk = ['succeeded', 'declined'].includes(status) && payments.verifySignature(ref, status, order.total, sig);
    if (!signatureOk) {
      audit.log('payment_signature_invalid', { userId, ip: req.ip, details: { orderId: order.id } });
      return res.status(400).render('error', {
        title: 'Payment not confirmed',
        message: 'We could not verify the payment response, so the order has not been confirmed.',
      });
    }
    if (order.status !== 'pending_payment') return res.redirect(`/orders/${order.id}`);

    // Defence in depth: confirm with the gateway itself, not only the redirect.
    const gw = payments.getSession(ref);
    const confirmed = status === 'succeeded' && gw && gw.status === 'succeeded' && gw.amount === order.total;

    let finalStatus = 'payment_failed';
    if (confirmed) {
      // All-or-nothing: stock is taken for every item and the order is marked
      // paid in one transaction; if any item is out of stock nothing changes.
      const markPaid = db.transaction(() => {
        for (const item of orderItems.all(order.id)) {
          if (takeStock.run(item.quantity, item.product_id, item.quantity).changes !== 1) {
            throw Object.assign(new Error('out of stock'), { outOfStock: true });
          }
        }
        setOrderStatus.run('paid', Date.now(), order.id);
      });
      try {
        markPaid();
        finalStatus = 'paid';
      } catch (err) {
        if (!err.outOfStock) throw err; // a real shop would refund the payment here
      }
    }
    if (finalStatus !== 'paid') setOrderStatus.run('payment_failed', Date.now(), order.id);

    audit.log(finalStatus === 'paid' ? 'payment_success' : 'payment_failed', { userId, ip: req.ip, details: { orderId: order.id, total: order.total } });
    req.session.flash = finalStatus === 'paid'
      ? { type: 'success', text: 'Payment received. Thank you for your order!' }
      : { type: 'error', text: 'The payment was not completed. Your order has not been confirmed. You can try again.' };
    res.redirect(`/orders/${order.id}`);
  });

  // ------------------------------------------------------------------ orders
  router.get('/orders', (req, res) => {
    res.render('orders', { title: 'My orders', orders: ownOrders.all(req.session.user.id) });
  });

  router.get('/orders/:id', (req, res, next) => {
    const id = v.id(req.params.id);
    if (!id) return next();
    const order = ownOrder.get(id, req.session.user.id); // SR-07
    if (!order) {
      const other = orderExists.get(id);
      if (other) audit.log('access_denied', { userId: req.session.user.id, ip: req.ip, details: { path: req.originalUrl, reason: 'not owner' } });
      return next(); // 404: do not even reveal that the order exists
    }
    res.render('order', { title: `Order #${order.id}`, order, items: orderItems.all(order.id) });
  });

  return router;
};
