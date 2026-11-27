'use strict';
/**
 * Authentication and authorisation middleware.
 *
 * SR-06: every request to a protected resource is checked (complete mediation).
 *        Routes are mounted so that everything after requireLogin is private
 *        by default (deny by default).
 * SR-07: ownership is enforced in the queries themselves (WHERE user_id = ?).
 * SR-08: the admin area is guarded by requireRole('admin').
 */

function requireLogin(req, res, next) {
  if (req.session.user) return next();
  req.session.returnTo = req.method === 'GET' ? req.originalUrl : undefined;
  req.session.flash = { type: 'info', text: req.sessionExpired || 'Please log in to continue.' };
  return res.redirect('/login');
}

/*
 * "Your session expired" message (SR-05 idle timeout).
 *
 * When the 30-minute idle timeout passes, the browser deletes the session
 * cookie, so the server cannot tell an expired login from a visitor who never
 * logged in. A second cookie, set at login and removed at logout, tells them
 * apart. It holds only "1": no session id, no user data, nothing secret.
 */
const SESSION_HINT = 'ss_active';
const HINT_OPTIONS = { httpOnly: true, secure: true, sameSite: 'strict', path: '/' };

function setSessionHint(res) {
  res.cookie(SESSION_HINT, '1', { ...HINT_OPTIONS, maxAge: 7 * 24 * 60 * 60 * 1000 });
}

function clearSessionHint(res) {
  res.clearCookie(SESSION_HINT, HINT_OPTIONS);
}

function hasSessionHint(req) {
  return new RegExp(`(?:^|;\\s*)${SESSION_HINT}=1(?:;|$)`).test(req.headers.cookie || '');
}

function detectExpiredSession(idleMinutes) {
  const text = `Your session expired after ${idleMinutes} minutes without activity. Please log in again.`;
  return (req, res, next) => {
    if (!req.session.user && hasSessionHint(req)) {
      req.sessionExpired = text; // used by requireLogin when it redirects
      if (!res.locals.flash) res.locals.flash = { type: 'info', text }; // shown if this page renders
      clearSessionHint(res); // show the message once
    }
    next();
  };
}

function requireRole(role, audit) {
  return (req, res, next) => {
    const user = req.session.user;
    if (!user) return requireLogin(req, res, next);
    if (user.role === role) return next();
    audit.log('access_denied', { userId: user.id, ip: req.ip, details: { path: req.originalUrl, needed: role } });
    return res.status(403).render('error', {
      title: 'Access denied',
      message: 'You do not have permission to view this page.',
    });
  };
}

/**
 * Loads the current user on each request and logs the session out if the
 * account was deleted or anonymised, its role changed, or its password was changed after
 * this session was created (e.g. after a password reset).
 */
function loadUser(db) {
  const stmt = db.prepare('SELECT id, email, name, role, password_changed_at, deleted_at FROM users WHERE id = ?');
  return (req, res, next) => {
    const sess = req.session.user;
    if (sess) {
      const row = stmt.get(sess.id);
      // Admin sessions must have passed two-factor authentication (ADR-15);
      // this also ends admin sessions created before 2FA was introduced.
      const missingMfa = row && row.role === 'admin' && sess.mfa !== true;
      if (!row || row.deleted_at || row.role !== sess.role || row.password_changed_at > sess.authAt || missingMfa) {
        return req.session.regenerate(() => {
          req.session.flash = {
            type: 'info',
            text: missingMfa ? 'Administrators now log in with two-factor authentication. Please log in again.' : 'Your session has ended. Please log in again.',
          };
          res.redirect('/login');
        });
      }
      sess.name = row.name;
      sess.email = row.email;
    }
    res.locals.currentUser = req.session.user || null;
    next();
  };
}

module.exports = { requireLogin, requireRole, loadUser, detectExpiredSession, setSessionHint, clearSessionHint, SESSION_HINT };
