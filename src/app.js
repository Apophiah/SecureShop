'use strict';
/**
 * Express application. Order of middleware matters for security:
 * headers -> rate limits -> body limits -> session -> CSRF -> user -> routes
 * (public first, then everything private by default) -> 404 -> error handler.
 */
const crypto = require('crypto');
const path = require('path');
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');

const { createAudit } = require('./security/audit');
const { createLogger } = require('./security/logger');
const { csrfProtection } = require('./security/csrf');
const { loadUser, requireLogin, requireRole, detectExpiredSession } = require('./security/auth');
const { SqliteSessionStore } = require('./security/session-store');

function createApp({ config, db, logger }) {
  logger = logger || createLogger(config.logDir);
  const audit = createAudit(db);
  const app = express();

  app.set('views', path.join(config.root, 'views'));
  app.set('view engine', 'ejs');
  app.set('trust proxy', config.trustProxy); // off by default: do not trust X-Forwarded-* headers unless behind a configured proxy
  app.locals.formatMoney = (amount) =>
    new Intl.NumberFormat(config.locale, { style: 'currency', currency: config.currency }).format(amount);
  app.locals.formatDate = (ms) => new Date(ms).toLocaleString('en-GB');
  app.locals.currency = config.currency;
  app.locals.demo = config.demo;
  app.locals.statusLabel = (s) => String(s).replace(/_/g, ' ');
  const { CATEGORIES, categoryName } = require('./catalog');
  app.locals.categories = CATEGORIES;
  app.locals.categoryName = categoryName;

  // ---- Security headers (SR-04 HSTS, SR-11 Content Security Policy) --------
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"], // no inline scripts, no third-party scripts
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:'],
          fontSrc: ["'self'"],
          connectSrc: ["'self'"],
          formAction: ["'self'"],
          frameAncestors: ["'none'"], // no clickjacking
          objectSrc: ["'none'"],
          baseUri: ["'self'"],
          upgradeInsecureRequests: [],
        },
      },
      strictTransportSecurity: { maxAge: config.hstsMaxAge, includeSubDomains: true },
      referrerPolicy: { policy: 'same-origin' },
      xFrameOptions: { action: 'deny' },
      crossOriginEmbedderPolicy: false,
    })
  );
  app.use((req, res, next) => {
    res.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    next();
  });

  // Safe defaults for every template variable, set before anything that can
  // fail (rate limiter, body parser), so error pages always render cleanly.
  app.use((req, res, next) => {
    req.id = crypto.randomBytes(6).toString('hex'); // links a user-facing error to the private log entry
    Object.assign(res.locals, { path: req.path, currentUser: null, flash: null, cartCount: 0, wishlist: [], csrfToken: '', currentUrl: '/' });
    next();
  });

  // ---- Availability: rate limiting and request size limits (DoS) ------------
  app.use(
    rateLimit({
      windowMs: 15 * 60 * 1000,
      limit: config.globalRateLimit,
      standardHeaders: 'draft-8',
      legacyHeaders: false,
      handler: (req, res) => res.status(429).render('error', { title: 'Too many requests', message: 'Please slow down and try again in a few minutes.' }),
    })
  );
  app.use(express.urlencoded({ extended: false, limit: '20kb', parameterLimit: 50 }));

  // Static files: CSS, JS and placeholder images only (nothing user-uploaded).
  app.use(express.static(path.join(config.root, 'public'), { index: false, dotfiles: 'deny', maxAge: '1h' }));

  // ---- Sessions (SR-05) -----------------------------------------------------
  const sessionStore = new SqliteSessionStore(db);
  app.use(
    session({
      name: 'ssid', // not the default "connect.sid", which reveals the framework
      secret: config.sessionSecret,
      store: sessionStore,
      resave: false,
      saveUninitialized: true, // anonymous visitors need a session for the cart and CSRF token
      rolling: true, // idle timeout: expiry is pushed forward on each request
      cookie: {
        httpOnly: true, // not readable from JavaScript (limits XSS impact)
        secure: true, // only sent over HTTPS
        sameSite: 'strict', // not sent on cross-site requests (CSRF layer 2)
        maxAge: config.sessionIdleMinutes * 60 * 1000,
      },
    })
  );

  // Flash messages (one-time notices shown after a redirect).
  app.use((req, res, next) => {
    res.locals.flash = req.session.flash || null;
    delete req.session.flash;
    res.locals.cartCount = Object.values(req.session.cart || {}).reduce((a, b) => a + b, 0);
    res.locals.wishlist = req.session.wishlist || [];
    res.locals.currentUrl = req.originalUrl.length <= 250 ? req.originalUrl : req.path;
    res.locals.path = req.path;
    res.locals.currentUser = req.session.user || null;
    next();
  });

  app.use(csrfProtection(audit)); // SR-12
  app.use(loadUser(db));
  app.use(detectExpiredSession(config.sessionIdleMinutes)); // SR-05: tell users their session timed out

  const ctx = { config, db, audit, logger };

  // ---- Public routes --------------------------------------------------------
  app.use(require('./routes/shop')(ctx));
  if (config.demo) app.use(require('./routes/demo')(ctx)); // replaces login and sign-up in the online demo
  app.use(require('./routes/auth')(ctx));
  app.use(require('./routes/mfa')(ctx)); // admins' second login step (before login is complete)

  // ---- Everything below requires login (deny by default, SR-06) -------------
  app.use('/admin', requireRole('admin', audit), require('./routes/admin')(ctx)); // SR-08
  app.use(requireLogin);
  app.use(require('./routes/account')(ctx));
  app.use('/reviews', requireRole('customer', audit), require('./routes/reviews')(ctx));
  // Shopping is for customers only: administrators cannot buy (Section 2).
  app.use(['/cart', '/checkout', '/orders', '/payment', '/sandbox-gateway'], requireRole('customer', audit));
  app.use(require('./routes/orders')(ctx));
  app.use(require('./routes/gateway')(ctx));

  // ---- 404 and generic error handling (SR-15) -------------------------------
  app.use((req, res) => {
    res.status(404).render('error', { title: 'Page not found', message: 'The page you asked for does not exist.' });
  });

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    const status = err.status && err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) {
      logger.error('Unhandled error', { requestId: req.id, path: req.path, method: req.method, error: err.message, stack: err.stack });
    }
    const reference = req.id || 'n/a';
    res.status(status).render(
      'error',
      {
        title: status === 500 ? 'Something went wrong' : 'Request could not be processed',
        message: status === 500 ? `An unexpected error occurred. Reference: ${reference}` : 'The request was not valid.',
      },
      (renderErr, html) => {
        if (renderErr) {
          // Even if the error page itself fails, never fall back to Express's
          // default handler, which would show a stack trace.
          logger.error('Error page failed to render', { requestId: reference, error: renderErr.message });
          return res.type('text/plain').send(`Something went wrong. Reference: ${reference}`);
        }
        res.send(html);
      }
    );
  });

  app.locals.audit = audit;
  app.locals.sessionStore = sessionStore;
  return app;
}

module.exports = { createApp };
