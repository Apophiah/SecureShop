'use strict';
/**
 * Public online demo (used on Vercel, see api/index.js).
 *
 * Vercel runs the shop only while people visit it, and only the temporary
 * folder is writable. The database is therefore created again each time a new
 * copy of the app starts, and everything in it is eventually erased.
 *
 * - Secrets are random and live only in memory (SR-19). They protect sessions
 *   stored in the same temporary database, so nothing outlives them.
 * - No administrator account exists in the demo.
 * - Visitors get their own temporary account, so no password is published.
 */
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { buildConfig } = require('./config');
const { openDatabase } = require('./db');
const { createApp } = require('./app');
const { createLogger } = require('./security/logger');
const { seedCatalog } = require('../scripts/seed-catalog');

function createDemoApp(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secureshop-demo-'));
  const config = buildConfig({
    demo: true,
    trustProxy: 1, // Vercel's proxy ends HTTPS and sets X-Forwarded-For / -Proto
    sessionSecret: crypto.randomBytes(48).toString('base64url'),
    paymentSecret: crypto.randomBytes(48).toString('base64url'),
    dbPath: path.join(dir, 'secureshop.db'),
    uploadDir: path.join(dir, 'uploads'),
    logDir: path.join(dir, 'logs'),
    ...overrides,
  });
  const db = openDatabase(config.dbPath);
  seedCatalog(db, config.uploadDir, { stableNames: true });
  const logger = createLogger(config.logDir);
  const app = createApp({ config, db, logger });
  app.locals.db = db;
  return app;
}

module.exports = { createDemoApp };
