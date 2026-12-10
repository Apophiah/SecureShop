'use strict';
/**
 * Central configuration.
 *
 * SR-19: secrets (session secret, payment-gateway signing key) come from
 * environment variables / the .env file, never from source code.
 * `npm run setup` creates a .env file with freshly generated random secrets.
 */
const path = require('path');

require('dotenv').config({ path: path.join(__dirname, '..', '.env'), quiet: true });

const ROOT = path.join(__dirname, '..');

function int(value, fallback) {
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
}

function buildConfig(overrides = {}) {
  const env = process.env;
  const production = (overrides.env || env.NODE_ENV) === 'production';

  const config = {
    env: production ? 'production' : 'development',
    production,
    root: ROOT,

    // Network
    host: env.PUBLIC_HOST || 'localhost', // used for HTTP -> HTTPS redirects (never trust the Host header)
    httpsPort: int(env.HTTPS_PORT, 3443),
    httpPort: int(env.HTTP_PORT, 3000),
    tlsKeyPath: env.TLS_KEY_PATH || path.join(ROOT, 'certs', 'key.pem'),
    tlsCertPath: env.TLS_CERT_PATH || path.join(ROOT, 'certs', 'cert.pem'),

    // Public online demo and the proxy in front of it. Off unless src/demo.js
    // turns them on; there is deliberately no environment variable for them.
    demo: false,
    trustProxy: false,

    // Storage
    dbPath: env.DB_PATH || path.join(ROOT, 'data', 'secureshop.db'),
    uploadDir: env.UPLOAD_DIR || path.join(ROOT, 'uploads'),
    logDir: env.LOG_DIR || path.join(ROOT, 'logs'),

    // Secrets (SR-19)
    sessionSecret: env.SESSION_SECRET,
    paymentSecret: env.PAYMENT_SECRET,

    // Sessions (SR-05)
    sessionIdleMinutes: int(env.SESSION_IDLE_MINUTES, 30),

    // HSTS (SR-04). Long in production; short in development so a laptop's
    // browser is not locked to HTTPS on localhost for a year.
    hstsMaxAge: int(env.HSTS_MAX_AGE, production ? 31536000 : 300),

    // Brute force protection (SR-03)
    maxFailedLogins: int(env.MAX_FAILED_LOGINS, 5),
    lockoutMinutes: int(env.LOCKOUT_MINUTES, 15),
    loginRateLimit: int(env.LOGIN_RATE_LIMIT, 10), // attempts per IP per 15 minutes
    globalRateLimit: int(env.GLOBAL_RATE_LIMIT, 600), // requests per IP per 15 minutes

    // Uploads (SR-17)
    maxUploadBytes: int(env.MAX_UPLOAD_BYTES, 2 * 1024 * 1024),

    // Display
    currency: env.CURRENCY || 'RWF',
    locale: env.LOCALE || 'en-RW',

    // Bcrypt work factor (SR-01). 12 is a sensible default in 2026.
    bcryptRounds: int(env.BCRYPT_ROUNDS, 12),

    ...overrides,
  };

  const missing = [];
  if (!config.sessionSecret || config.sessionSecret.length < 32) missing.push('SESSION_SECRET (at least 32 characters)');
  if (!config.paymentSecret || config.paymentSecret.length < 32) missing.push('PAYMENT_SECRET (at least 32 characters)');
  if (missing.length) {
    // Fail safe: refuse to start with missing or weak secrets.
    throw new Error(`Missing or weak secrets: ${missing.join(', ')}. Run "npm run setup" to generate a .env file.`);
  }
  return config;
}

module.exports = { buildConfig, ROOT };
