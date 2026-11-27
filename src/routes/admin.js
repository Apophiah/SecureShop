'use strict';
/**
 * Administrator panel (mounted at /admin behind requireRole('admin'), SR-08).
 *
 * Admins manage products and orders and can read the audit log. They never
 * see password hashes (no query here selects password_hash).
 * Every change is written to the audit log (SR-16).
 */
const express = require('express');
const multer = require('multer');
const v = require('../security/validate');
const { verifyCsrf } = require('../security/csrf');
const { createUploader, saveImage } = require('../security/upload');
const { createAlerts } = require('../security/alerts');
const { CATEGORY_SLUGS } = require('../catalog');

const ORDER_STATUSES = ['pending_payment', 'paid', 'payment_failed', 'shipped', 'delivered', 'cancelled'];
// Allowed status changes. Anything not listed is refused (fail-safe default).
const TRANSITIONS = {
  pending_payment: ['cancelled'],
  payment_failed: ['cancelled'],
  paid: ['shipped', 'cancelled'],
  shipped: ['delivered'],
  delivered: [],
  cancelled: [],
};

module.exports = function adminRoutes({ config, db, audit }) {
  const router = express.Router();
  const upload = createUploader(config);
  const alerts = createAlerts(db);

  const stats = db.prepare(`SELECT
      (SELECT COUNT(*) FROM products WHERE active = 1) AS products,
      (SELECT COUNT(*) FROM orders) AS orders,
      (SELECT COUNT(*) FROM orders WHERE status = 'paid') AS toShip,
      (SELECT COUNT(*) FROM users WHERE role = 'customer' AND deleted_at IS NULL) AS customers,
      (SELECT COALESCE(SUM(total), 0) FROM orders WHERE status IN ('paid', 'shipped', 'delivered')) AS revenue`);
  const allProducts = db.prepare('SELECT id, name, price, old_price, stock, image, active, category, featured FROM products ORDER BY active DESC, name');
  const getProduct = db.prepare('SELECT * FROM products WHERE id = ?');
  const insertProduct = db.prepare(
    `INSERT INTO products (name, description, price, old_price, stock, image, category, brand, featured, active, created_at, updated_at)
     VALUES (@name, @description, @price, @old_price, @stock, @image, @category, @brand, @featured, 1, @now, @now)`
  );
  const updateProduct = db.prepare(
    `UPDATE products SET name = @name, description = @description, price = @price, old_price = @old_price, stock = @stock,
       category = @category, brand = @brand, featured = @featured, image = COALESCE(@image, image), updated_at = @now WHERE id = @id`
  );
  const setActive = db.prepare('UPDATE products SET active = ?, updated_at = ? WHERE id = ?');
  const allOrders = db.prepare(
    'SELECT o.id, o.status, o.total, o.created_at, u.email FROM orders o JOIN users u ON u.id = o.user_id ORDER BY o.id DESC LIMIT 500'
  );
  const getOrder = db.prepare(
    'SELECT o.*, u.email, u.name AS customer_name FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = ?'
  );
  const orderItems = db.prepare('SELECT product_id, name, unit_price, quantity FROM order_items WHERE order_id = ?');
  const setStatus = db.prepare('UPDATE orders SET status = ?, updated_at = ? WHERE id = ? AND status = ?');
  const recentAudit = db.prepare(
    'SELECT a.id, a.ts, a.event, a.details, a.ip, u.email FROM audit_log a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 300'
  );

  // Admin pages must never be cached by the browser or a proxy.
  router.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  router.get('/', (req, res) => {
    res.render('admin/dashboard', { title: 'Admin dashboard', stats: stats.get(), alerts: alerts.current() });
  });

  // ---------------------------------------------------------------- products
  function readProduct(body, errors) {
    const product = {
      name: v.text(body.name, errors, { field: 'Name', min: 2, max: 100 }),
      description: v.text(body.description, errors, { field: 'Description', max: 2000 }),
      price: v.intInRange(body.price, errors, { field: 'Price', min: 0, max: 100000000 }),
      stock: v.intInRange(body.stock, errors, { field: 'Stock', min: 0, max: 100000 }),
      // Optional fields keep the old forms (and tests) working: sensible defaults when absent.
      category: body.category === undefined ? 'accessories' : v.oneOf(body.category, CATEGORY_SLUGS, errors, 'Category'),
      brand: v.text(body.brand, errors, { field: 'Brand', max: 40 }),
      old_price: null,
      featured: body.featured === '1' ? 1 : 0,
    };
    if (v.str(body.old_price).trim() !== '') {
      product.old_price = v.intInRange(body.old_price, errors, { field: 'Original price', min: 0, max: 100000000 });
      if (product.old_price <= product.price) errors.push('Original price must be higher than the price (it is shown as a discount).');
    }
    return product;
  }

  // Runs multer, turns its errors into friendly messages, then checks CSRF
  // before anything is stored (SR-12 + SR-17).
  function parseUpload(req, res, next) {
    upload(req, res, (err) => {
      if (err) {
        req.uploadError = err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE'
          ? `Image is too large (maximum ${Math.round(config.maxUploadBytes / 1024 / 1024)} MB).`
          : 'The upload could not be processed.';
        req.body = req.body || {};
      }
      next();
    });
  }

  function storeImage(req, errors) {
    if (req.uploadError) {
      errors.push(req.uploadError);
      return null;
    }
    if (!req.file) return null;
    try {
      return saveImage(req.file, config.uploadDir);
    } catch (e) {
      errors.push(e.userMessage || 'The image could not be saved.');
      audit.log('upload_rejected', { userId: req.session.user.id, ip: req.ip, details: { originalName: String(req.file.originalname).slice(0, 100), size: req.file.size } });
      return null;
    }
  }

  router.get('/products', (req, res) => {
    res.render('admin/products', { title: 'Manage products', products: allProducts.all() });
  });

  router.get('/products/new', (req, res) => {
    res.render('admin/product-form', { title: 'Add product', product: {}, errors: [] });
  });

  router.post('/products/new', parseUpload, verifyCsrf(audit), (req, res) => {
    const errors = [];
    const product = readProduct(req.body, errors);
    const image = errors.length ? null : storeImage(req, errors);
    if (errors.length) return res.status(400).render('admin/product-form', { title: 'Add product', product, errors });
    const info = insertProduct.run({ ...product, image, now: Date.now() });
    audit.log('product_created', { userId: req.session.user.id, ip: req.ip, details: { productId: Number(info.lastInsertRowid), name: product.name, price: product.price } });
    req.session.flash = { type: 'success', text: `Product "${product.name}" added.` };
    res.redirect('/admin/products');
  });

  router.get('/products/:id/edit', (req, res, next) => {
    const id = v.id(req.params.id);
    const product = id && getProduct.get(id);
    if (!product) return next();
    res.render('admin/product-form', { title: 'Edit product', product, errors: [] });
  });

  router.post('/products/:id/edit', parseUpload, verifyCsrf(audit), (req, res, next) => {
    const id = v.id(req.params.id);
    const existing = id && getProduct.get(id);
    if (!existing) return next();
    const errors = [];
    const product = readProduct(req.body, errors);
    const image = errors.length ? null : storeImage(req, errors);
    if (errors.length) {
      return res.status(400).render('admin/product-form', { title: 'Edit product', product: { ...existing, ...product }, errors });
    }
    updateProduct.run({ ...product, image, now: Date.now(), id });
    audit.log('product_updated', {
      userId: req.session.user.id, ip: req.ip,
      details: { productId: id, oldPrice: existing.price, newPrice: product.price, oldStock: existing.stock, newStock: product.stock },
    });
    req.session.flash = { type: 'success', text: `Product "${product.name}" updated.` };
    res.redirect('/admin/products');
  });

  router.post('/products/:id/toggle', (req, res, next) => {
    const id = v.id(req.params.id);
    const product = id && getProduct.get(id);
    if (!product) return next();
    const active = product.active ? 0 : 1;
    setActive.run(active, Date.now(), id);
    audit.log(active ? 'product_restored' : 'product_removed', { userId: req.session.user.id, ip: req.ip, details: { productId: id } });
    req.session.flash = { type: 'success', text: `Product "${product.name}" ${active ? 'restored' : 'removed from the shop'}.` };
    res.redirect('/admin/products');
  });

  // ------------------------------------------------------------------ orders
  router.get('/orders', (req, res) => {
    res.render('admin/orders', { title: 'All orders', orders: allOrders.all() });
  });

  router.get('/orders/:id', (req, res, next) => {
    const id = v.id(req.params.id);
    const order = id && getOrder.get(id);
    if (!order) return next();
    res.render('admin/order', { title: `Order #${order.id}`, order, items: orderItems.all(id), next: TRANSITIONS[order.status] });
  });

  router.post('/orders/:id/status', (req, res, next) => {
    const id = v.id(req.params.id);
    const order = id && getOrder.get(id);
    if (!order) return next();
    const errors = [];
    const status = v.oneOf(req.body.status, ORDER_STATUSES, errors, 'Status');
    if (errors.length || !TRANSITIONS[order.status].includes(status)) {
      req.session.flash = { type: 'error', text: `An order cannot move from "${order.status}" to "${status}".` };
      return res.redirect(`/admin/orders/${id}`);
    }
    // "AND status = ?" makes the update safe if two admins act at once.
    if (setStatus.run(status, Date.now(), id, order.status).changes === 1) {
      audit.log('order_status_changed', { userId: req.session.user.id, ip: req.ip, details: { orderId: id, from: order.status, to: status } });
      req.session.flash = { type: 'success', text: `Order #${id} is now "${status.replace(/_/g, ' ')}".` };
    }
    res.redirect(`/admin/orders/${id}`);
  });

  // --------------------------------------------------------------- audit log
  router.get('/audit', (req, res) => {
    res.render('admin/audit', { title: 'Audit log', entries: recentAudit.all(), integrity: audit.verify(), alerts: alerts.current() });
  });

  return router;
};
