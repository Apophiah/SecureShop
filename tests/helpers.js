'use strict';
/**
 * Test helpers: start a real HTTPS instance of SecureShop on a random port
 * with a temporary database, and a small HTTP client with a cookie jar.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const http = require('http');
const crypto = require('crypto');
const selfsigned = require('selfsigned');

const { buildConfig } = require('../src/config');
const { openDatabase } = require('../src/db');
const { createApp } = require('../src/app');
const { createLogger } = require('../src/security/logger');
const { createRedirectServer } = require('../src/server');
const { hashPassword } = require('../src/security/passwords');
const totp = require('../src/security/totp');

let certPromise;
function testCert() {
  certPromise = certPromise || selfsigned.generate([{ name: 'commonName', value: 'localhost' }], { keySize: 2048, algorithm: 'sha256' });
  return certPromise;
}

async function startServer(overrides = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secureshop-test-'));
  const config = buildConfig({
    sessionSecret: crypto.randomBytes(32).toString('hex'),
    paymentSecret: crypto.randomBytes(32).toString('hex'),
    dbPath: path.join(dir, 'test.db'),
    uploadDir: path.join(dir, 'uploads'),
    logDir: path.join(dir, 'logs'),
    bcryptRounds: 10,
    loginRateLimit: 100,
    globalRateLimit: 10000,
    ...overrides,
  });
  const db = openDatabase(config.dbPath);
  const logger = createLogger(config.logDir, { silent: true });
  const app = createApp({ config, db, logger });
  const pems = await testCert();
  const server = https.createServer({ key: pems.private, cert: pems.cert, minVersion: 'TLSv1.2' }, app);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  config.httpsPort = server.address().port;
  const redirect = createRedirectServer(config);
  await new Promise((r) => redirect.listen(0, '127.0.0.1', r));

  // Seed two products
  const now = Date.now();
  const ins = db.prepare('INSERT INTO products (name, description, price, stock, active, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)');
  ins.run('Test Keyboard', 'A keyboard', 50000, 10, now, now);
  ins.run('Test Mouse', 'A mouse', 15000, 5, now, now);

  const box = totp.createSecretBox(config.sessionSecret);
  const totpSecrets = {};

  return {
    config,
    db,
    dir,
    port: config.httpsPort,
    httpPort: redirect.address().port,
    totpSecrets, // email -> 2FA secret (Buffer), so tests can make codes
    /** Admins get two-factor authentication set up unless { enrol2fa: false }. */
    async createUser(email, password, role = 'customer', name = 'Test User', { enrol2fa = true } = {}) {
      const t = Date.now() - 1000;
      let sealed = null;
      if (role === 'admin' && enrol2fa) {
        totpSecrets[email] = totp.newSecret();
        sealed = box.seal(totpSecrets[email]);
      }
      const info = db
        .prepare('INSERT INTO users (email, name, password_hash, role, password_changed_at, created_at, totp_secret) VALUES (?, ?, ?, ?, ?, ?, ?)')
        .run(email, name, await hashPassword(password, 10), role, t, t, sealed);
      return Number(info.lastInsertRowid);
    },
    async close() {
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
      await new Promise((r) => redirect.close(r));
      app.locals.sessionStore.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** Minimal HTTPS client that keeps cookies and never follows redirects. */
class Client {
  constructor(port) {
    this.port = port;
    this.cookies = {};
    this.lastSetCookie = [];
  }

  cookieHeader() {
    return Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
  }

  request(method, urlPath, { body, headers = {} } = {}) {
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          host: '127.0.0.1', port: this.port, method, path: urlPath, rejectUnauthorized: false,
          headers: { ...(Object.keys(this.cookies).length ? { cookie: this.cookieHeader() } : {}), ...headers },
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            const setCookie = res.headers['set-cookie'] || [];
            this.lastSetCookie = setCookie;
            for (const c of setCookie) {
              const [pair] = c.split(';');
              const i = pair.indexOf('=');
              const name = pair.slice(0, i);
              const value = pair.slice(i + 1);
              if (/Expires=Thu, 01 Jan 1970/i.test(c)) delete this.cookies[name];
              else this.cookies[name] = value;
            }
            resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') });
          });
        }
      );
      req.on('error', reject);
      if (body) req.write(body);
      req.end();
    });
  }

  get(p) {
    return this.request('GET', p);
  }

  post(p, form = {}) {
    const body = new URLSearchParams(form).toString();
    return this.request('POST', p, { body, headers: { 'content-type': 'application/x-www-form-urlencoded', 'content-length': Buffer.byteLength(body) } });
  }

  postMultipart(p, fields, file) {
    const boundary = '----secureshoptest' + crypto.randomBytes(8).toString('hex');
    const parts = [];
    for (const [k, v] of Object.entries(fields)) {
      parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${k}"\r\n\r\n${v}\r\n`));
    }
    if (file) {
      parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="image"; filename="${file.filename}"\r\nContent-Type: ${file.contentType}\r\n\r\n`));
      parts.push(file.content, Buffer.from('\r\n'));
    }
    parts.push(Buffer.from(`--${boundary}--\r\n`));
    const body = Buffer.concat(parts);
    return this.request('POST', p, { body, headers: { 'content-type': `multipart/form-data; boundary=${boundary}`, 'content-length': body.length } });
  }

  /** Loads a page and returns the CSRF token from its forms. */
  async csrf(p = '/login') {
    const res = await this.get(p);
    const m = res.text.match(/name="_csrf" value="([a-f0-9]{64})"/);
    if (!m) throw new Error(`No CSRF token on ${p} (status ${res.status})`);
    return m[1];
  }

  async login(email, password) {
    const _csrf = await this.csrf('/login');
    return this.post('/login', { _csrf, email, password });
  }
}

function httpGet(port, p) {
  return new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port, path: p }, (res) => {
      res.resume();
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
    }).on('error', reject);
  });
}

module.exports = { startServer, Client, httpGet };
