'use strict';
/**
 * Server-side session store in SQLite (SR-05).
 *
 * Only a random session id travels in the cookie; the session data (who is
 * logged in, the cart, the CSRF token) stays on the server. Expired sessions
 * are purged every 15 minutes. Written in-house instead of adding another
 * third-party package (SR-18: minimal dependencies).
 */
const session = require('express-session');

class SqliteSessionStore extends session.Store {
  constructor(db, { purgeIntervalMs = 15 * 60 * 1000 } = {}) {
    super();
    db.exec(`CREATE TABLE IF NOT EXISTS app_sessions (
      sid     TEXT PRIMARY KEY,
      data    TEXT NOT NULL,
      expires INTEGER NOT NULL
    )`);
    this.stmts = {
      get: db.prepare('SELECT data FROM app_sessions WHERE sid = ? AND expires > ?'),
      set: db.prepare('INSERT INTO app_sessions (sid, data, expires) VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET data = excluded.data, expires = excluded.expires'),
      touch: db.prepare('UPDATE app_sessions SET expires = ? WHERE sid = ?'),
      destroy: db.prepare('DELETE FROM app_sessions WHERE sid = ?'),
      purge: db.prepare('DELETE FROM app_sessions WHERE expires <= ?'),
    };
    this.timer = setInterval(() => this.purge(), purgeIntervalMs);
    this.timer.unref(); // do not keep the process alive just for this
  }

  static expiry(sess) {
    const e = sess && sess.cookie && sess.cookie.expires;
    return e ? new Date(e).getTime() : Date.now() + 24 * 3600 * 1000;
  }

  get(sid, cb) {
    try {
      const row = this.stmts.get.get(sid, Date.now());
      cb(null, row ? JSON.parse(row.data) : null);
    } catch (err) {
      cb(err);
    }
  }

  set(sid, sess, cb = () => {}) {
    try {
      this.stmts.set.run(sid, JSON.stringify(sess), SqliteSessionStore.expiry(sess));
      cb(null);
    } catch (err) {
      cb(err);
    }
  }

  touch(sid, sess, cb = () => {}) {
    try {
      this.stmts.touch.run(SqliteSessionStore.expiry(sess), sid);
      cb(null);
    } catch (err) {
      cb(err);
    }
  }

  destroy(sid, cb = () => {}) {
    try {
      this.stmts.destroy.run(sid);
      cb(null);
    } catch (err) {
      cb(err);
    }
  }

  purge() {
    try {
      this.stmts.purge.run(Date.now());
    } catch {
      /* database closed during shutdown */
    }
  }

  close() {
    clearInterval(this.timer);
  }
}

module.exports = { SqliteSessionStore };
