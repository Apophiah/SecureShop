'use strict';
/**
 * Anti-CSRF protection (SR-12) using the synchronizer-token pattern.
 *
 * A random token is kept in the server-side session and inserted as a hidden
 * field in every form. Any state-changing request (POST/PUT/PATCH/DELETE)
 * must send the same token back, otherwise it is rejected with 403.
 * The SameSite=Strict session cookie (SR-05) is a second, independent layer.
 */
const crypto = require('crypto');

function getToken(req) {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  return req.session.csrfToken;
}

function tokensMatch(expected, actual) {
  if (typeof expected !== 'string' || typeof actual !== 'string') return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(actual);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isValid(req) {
  const sent = (req.body && req.body._csrf) || req.get('x-csrf-token');
  return tokensMatch(req.session && req.session.csrfToken, sent);
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Global middleware. Multipart (file upload) requests are skipped here because
 * their body is only parsed later by multer; those routes call verifyCsrf()
 * themselves straight after parsing and before anything is saved.
 */
function csrfProtection(audit) {
  return (req, res, next) => {
    res.locals.csrfToken = getToken(req);
    if (SAFE_METHODS.has(req.method)) return next();
    if (req.is('multipart/form-data')) return next();
    if (isValid(req)) return next();
    return reject(req, res, audit);
  };
}

function verifyCsrf(audit) {
  return (req, res, next) => (isValid(req) ? next() : reject(req, res, audit));
}

function reject(req, res, audit) {
  audit.log('csrf_rejected', { userId: req.session?.user?.id, ip: req.ip, details: { path: req.path } });
  res.status(403).render('error', {
    title: 'Request blocked',
    message: 'Your session has expired or the form was submitted from another site. Please go back, reload the page and try again.',
  });
}

module.exports = { csrfProtection, verifyCsrf, getToken };
