'use strict';
/**
 * Public storefront: home page, catalogue search/filters, product pages,
 * wishlist and product images.
 *
 * SR-09/SR-10: every filter from the query string is validated against a
 * whitelist or a numeric range and passed to SQL as a bound parameter. The
 * ORDER BY clause is chosen from a fixed map, never built from user input.
 */
const express = require('express');
const v = require('../security/validate');
const { isSafeImageName } = require('../security/upload');
const { CATEGORY_SLUGS, categoryName } = require('../catalog');

const MAX_WISHLIST = 50;
const MAX_RECENT = 8;

const SORTS = {
  featured: 'p.featured DESC, (p.old_price IS NOT NULL) DESC, p.name',
  newest: 'p.created_at DESC, p.id DESC',
  'price-asc': 'p.price ASC, p.name',
  'price-desc': 'p.price DESC, p.name',
  rating: 'rating DESC, reviews DESC, p.name',
  discount: 'discount DESC, p.name',
};
const SORT_LABELS = {
  featured: 'Featured', newest: 'Newest arrivals', 'price-asc': 'Price: low to high',
  'price-desc': 'Price: high to low', rating: 'Top rated', discount: 'Biggest discount',
};

// Columns shared by every product listing (rating and review count come from reviews).
const COLUMNS = `p.id, p.name, p.description, p.price, p.old_price, p.stock, p.image, p.category, p.brand, p.featured, p.created_at,
  COALESCE(r.avg_rating, 0) AS rating, COALESCE(r.n, 0) AS reviews,
  CASE WHEN p.old_price > p.price THEN CAST(ROUND(100.0 * (p.old_price - p.price) / p.old_price) AS INTEGER) ELSE 0 END AS discount`;
const FROM = `FROM products p LEFT JOIN (
  SELECT product_id, AVG(rating) AS avg_rating, COUNT(*) AS n FROM product_reviews GROUP BY product_id
) r ON r.product_id = p.id`;

function notFound(res) {
  res.status(404).render('error', { title: 'Page not found', message: 'The page you asked for does not exist.' });
}

/** Optional whole-number filter: '' -> null, otherwise must be 0..1e9. */
function optionalAmount(value) {
  const s = v.str(value).trim();
  if (!/^\d{1,10}$/.test(s)) return null;
  const n = Number(s);
  return n <= 1000000000 ? n : null;
}

module.exports = function shopRoutes({ config, db }) {
  const router = express.Router();

  const sortStatements = {};
  // One prepared statement per sort order (the SQL text is fixed, only parameters vary).
  for (const [key, orderBy] of Object.entries(SORTS)) {
    sortStatements[key] = db.prepare(`SELECT ${COLUMNS} ${FROM}
      WHERE p.active = 1
        AND (@cat IS NULL OR p.category = @cat)
        AND (@q IS NULL OR p.name LIKE @q ESCAPE '\\' OR p.description LIKE @q ESCAPE '\\' OR p.brand LIKE @q ESCAPE '\\')
        AND (@min IS NULL OR p.price >= @min)
        AND (@max IS NULL OR p.price <= @max)
        AND (@instock = 0 OR p.stock > 0)
        AND (@deals = 0 OR p.old_price > p.price)
      ORDER BY ${orderBy} LIMIT 200`);
  }
  const byIds = db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE p.active = 1 AND p.id IN (SELECT value FROM json_each(?))`);
  const getOne = db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE p.id = ? AND p.active = 1`);
  const related = db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE p.active = 1 AND p.category = ? AND p.id <> ? ORDER BY p.featured DESC, p.name LIMIT 4`);
  const featured = db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE p.active = 1 AND p.featured = 1 ORDER BY p.name LIMIT 8`);
  const deals = db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE p.active = 1 AND p.old_price > p.price AND p.stock > 0 ORDER BY discount DESC LIMIT 8`);
  const newest = db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE p.active = 1 ORDER BY p.created_at DESC, p.id DESC LIMIT 8`);
  const categoryCounts = db.prepare('SELECT category, COUNT(*) AS n FROM products WHERE active = 1 GROUP BY category');
  const reviewsFor = db.prepare(
    `SELECT pr.rating, pr.comment, pr.created_at, u.name AS author,
       EXISTS (SELECT 1 FROM order_items oi JOIN orders o ON o.id = oi.order_id
               WHERE oi.product_id = pr.product_id AND o.user_id = pr.user_id AND o.status IN ('paid', 'shipped', 'delivered')) AS verified
     FROM product_reviews pr JOIN users u ON u.id = pr.user_id
     WHERE pr.product_id = ? ORDER BY pr.created_at DESC LIMIT 50`
  );
  const ratingBreakdown = db.prepare('SELECT rating, COUNT(*) AS n FROM product_reviews WHERE product_id = ? GROUP BY rating');
  const ownReview = db.prepare('SELECT rating, comment FROM product_reviews WHERE product_id = ? AND user_id = ?');

  /** Products in the order of the given id list (used for wishlist and recently viewed). */
  function productsInOrder(ids) {
    if (!ids.length) return [];
    const rows = byIds.all(JSON.stringify(ids));
    const map = new Map(rows.map((r) => [r.id, r]));
    return ids.map((id) => map.get(id)).filter(Boolean);
  }

  // ------------------------------------------------------------- home/search
  router.get('/', (req, res) => {
    const q = v.str(req.query.q).trim().slice(0, 100); // SR-09: length limited
    const cat = CATEGORY_SLUGS.includes(req.query.cat) ? req.query.cat : null;
    const sort = Object.hasOwn(SORTS, req.query.sort) ? req.query.sort : 'featured';
    let min = optionalAmount(req.query.min);
    let max = optionalAmount(req.query.max);
    if (min !== null && max !== null && min > max) [min, max] = [max, min];
    const instock = req.query.instock === '1' ? 1 : 0;
    const dealsOnly = req.query.deals === '1' ? 1 : 0;
    const filtering = Boolean(q || cat || min !== null || max !== null || instock || dealsOnly || req.query.sort);

    const escaped = q ? `%${q.replace(/[\\%_]/g, (c) => '\\' + c)}%` : null;
    const products = sortStatements[sort].all({ q: escaped, cat, min, max, instock, deals: dealsOnly });
    const counts = Object.fromEntries(categoryCounts.all().map((r) => [r.category, r.n]));

    res.render('home', {
      title: cat ? categoryName(cat) : q ? `Search: ${q}` : 'Shop',
      products, q, cat, sort, min, max, instock, dealsOnly, filtering, counts,
      sorts: SORT_LABELS,
      featured: filtering ? [] : featured.all(),
      deals: filtering ? [] : deals.all(),
      newest: filtering ? [] : newest.all(),
      recent: filtering ? [] : productsInOrder(req.session.recent || []),
    });
  });

  // ------------------------------------------------------------ product page
  router.get('/products/:id', (req, res) => {
    const id = v.id(req.params.id);
    const product = id && getOne.get(id);
    if (!product) return notFound(res);

    // Recently viewed (session only, ids only, capped).
    const recent = (req.session.recent || []).filter((x) => x !== product.id);
    const recentlyViewed = productsInOrder(recent.slice(0, 4));
    req.session.recent = [product.id, ...recent].slice(0, MAX_RECENT);

    const breakdown = Object.fromEntries(ratingBreakdown.all(product.id).map((r) => [r.rating, r.n]));
    const user = req.session.user;
    res.render('product', {
      title: product.name,
      product,
      related: related.all(product.category, product.id),
      recentlyViewed,
      reviews: reviewsFor.all(product.id),
      breakdown,
      myReview: user && user.role === 'customer' ? ownReview.get(product.id, user.id) : null,
    });
  });

  // ----------------------------------------------------------------- wishlist
  // Kept in the session (ids only), so visitors can save items before signing up.
  router.get('/wishlist', (req, res) => {
    res.render('wishlist', { title: 'Wishlist', products: productsInOrder(req.session.wishlist || []) });
  });

  router.post('/wishlist/toggle', (req, res) => {
    const id = v.id(req.body.product_id);
    const product = id && getOne.get(id);
    if (!product) {
      req.session.flash = { type: 'error', text: 'That product is not available.' };
      return res.redirect('/wishlist');
    }
    const list = req.session.wishlist || [];
    if (list.includes(id)) {
      req.session.wishlist = list.filter((x) => x !== id);
      req.session.flash = { type: 'info', text: `${product.name} removed from your wishlist.` };
    } else {
      req.session.wishlist = [id, ...list].slice(0, MAX_WISHLIST);
      req.session.flash = { type: 'success', text: `${product.name} saved to your wishlist.` };
    }
    // Go back to a local page only (no open redirect).
    const back = v.str(req.body.return_to);
    res.redirect(/^\/(?:[a-z0-9-]+(?:\/\d{1,10})?)?(?:\?[\w=&%+.-]{0,200})?$/i.test(back) ? back : '/wishlist');
  });

  // Uploaded images are served only by exact, validated file name (no path
  // traversal) with a fixed image content type and nosniff (set by helmet).
  router.get('/images/:name', (req, res) => {
    const name = req.params.name;
    if (!isSafeImageName(name)) return notFound(res);
    res.sendFile(name, { root: config.uploadDir, dotfiles: 'deny', maxAge: '1d' }, (err) => {
      if (err && !res.headersSent) notFound(res);
    });
  });

  return router;
};
