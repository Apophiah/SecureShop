'use strict';
/**
 * Automated security tests for SecureShop.
 * Each test names the security requirement (SR-xx) from the project plan,
 * Section 5.2, and matches a row of the test table in Section 6.4.
 *
 * Run with:  npm test
 */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { startServer, Client, httpGet } = require('./helpers');
const { createAudit } = require('../src/security/audit');
const { verifyPassword } = require('../src/security/passwords');
const { hotp, timeStep, base32Encode, base32Decode, verifyTotp } = require('../src/security/totp');

const PW_A = 'blue-river-stone-71';
const PW_B = 'quiet-forest-lamp-38';
const PW_ADMIN = 'admin-orange-cloud-95';

let srv;

/** Current 6-digit code for a test admin. */
function currentCode(server, email) {
  return hotp(server.totpSecrets[email], timeStep());
}

/**
 * Completes an admin's second login step. Tests log in far more often than
 * once per 30-second code, so the "last used code" marker is reset first;
 * replay protection itself is tested separately.
 */
async function complete2fa(client, server, email) {
  server.db.prepare('UPDATE users SET totp_last_step = 0 WHERE email = ?').run(email);
  const _csrf = await client.csrf('/login/2fa');
  const res = await client.post('/login/2fa', { _csrf, code: currentCode(server, email) });
  assert.equal(res.status, 302, `2FA for ${email} should succeed`);
  return res;
}

async function loggedIn(email, password, server = srv) {
  const c = new Client(server.port);
  const res = await c.login(email, password);
  assert.equal(res.status, 302, `login for ${email} should redirect`);
  if (res.headers.location === '/login/2fa') await complete2fa(c, server, email);
  return c;
}

async function placeOrder(client, { productId = 1, quantity = 1, extra = {} } = {}) {
  let _csrf = await client.csrf('/');
  await client.post('/cart/add', { _csrf, product_id: String(productId), quantity: String(quantity), ...extra });
  _csrf = await client.csrf('/checkout');
  const res = await client.post('/checkout', { _csrf, shipping_name: 'Alice Uwase', shipping_address: 'KG 11 Ave, Kigali, Rwanda', ...extra });
  assert.equal(res.status, 302);
  const ref = res.headers.location.split('/').pop();
  const order = srv.db.prepare('SELECT * FROM orders WHERE payment_ref = ?').get(ref);
  return { ref, order };
}

/** Last development "email" sent to an address (from logs/outbox.log). */
function lastEmailTo(email) {
  const file = path.join(srv.config.logDir, 'outbox.log');
  const lines = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split('\n') : [];
  return lines.filter((l) => l.includes(`To: ${email} |`)).pop() || '';
}

async function register(client, { name, email, password }) {
  const _csrf = await client.csrf('/register');
  return client.post('/register', { _csrf, name, email, password, confirm: password });
}

/** Signs up and confirms through the emailed link, like a real user. */
async function registerAndConfirm(client, details) {
  const res = await register(client, details);
  assert.equal(res.status, 302);
  const token = lastEmailTo(details.email).match(/confirm-email\/([a-f0-9]{64})/)[1];
  const _csrf = await client.csrf(`/confirm-email/${token}`);
  return { token, res: await client.post(`/confirm-email/${token}`, { _csrf }) };
}

const auditDetails = (event) => srv.db.prepare('SELECT details FROM audit_log WHERE event = ? ORDER BY id').all(event).map((r) => r.details);

async function pay(client, ref, card) {
  const _csrf = await client.csrf(`/sandbox-gateway/pay/${ref}`);
  const res = await client.post(`/sandbox-gateway/pay/${ref}`, { _csrf, card_number: card, expiry: '12/30', cvc: '123' });
  assert.equal(res.status, 302);
  return client.get(res.headers.location);
}

before(async () => {
  srv = await startServer();
  await srv.createUser('alice@example.com', PW_A, 'customer', 'Alice Uwase');
  await srv.createUser('bob@example.com', PW_B, 'customer', 'Bob Mugisha');
  await srv.createUser('admin@example.com', PW_ADMIN, 'admin', 'Shop Admin');
});

after(async () => {
  await srv.close();
});

describe('SR-01 / SR-02 Passwords', () => {
  it('SR-01: passwords are stored as salted bcrypt hashes, never in plain text', async () => {
    const c = new Client(srv.port);
    const { res } = await registerAndConfirm(c, { name: 'Claire Ingabire', email: 'claire@example.com', password: 'sunny-hill-path-62' });
    assert.equal(res.status, 302);
    const row = srv.db.prepare('SELECT password_hash FROM users WHERE email = ?').get('claire@example.com');
    assert.match(row.password_hash, /^\$2[aby]\$\d{2}\$.{53}$/, 'bcrypt hash format');
    assert.ok(!row.password_hash.includes('sunny-hill-path-62'));
    const dbFile = fs.readFileSync(srv.config.dbPath);
    assert.ok(!dbFile.includes(Buffer.from('sunny-hill-path-62')), 'plain password not anywhere in the database file');
  });

  it('SR-02: weak, short and common passwords are rejected', async () => {
    const c = new Client(srv.port);
    for (const pw of ['short1', 'password123', 'onlyletterslong', 'qwerty12345']) {
      const _csrf = await c.csrf('/register');
      const res = await c.post('/register', { _csrf, name: 'Weak User', email: `weak${pw.length}@example.com`, password: pw, confirm: pw });
      assert.equal(res.status, 400, `"${pw}" should be rejected`);
    }
  });
});

describe('SR-03 Brute-force protection', () => {
  it('locks the account after 5 failed logins, even with the right password afterwards', async () => {
    await srv.createUser('victim@example.com', 'correct-horse-battery-9');
    const c = new Client(srv.port);
    for (let i = 0; i < 5; i++) {
      const res = await c.login('victim@example.com', `wrong-guess-${i}`);
      assert.equal(res.status, 401);
    }
    const res = await c.login('victim@example.com', 'correct-horse-battery-9');
    assert.equal(res.status, 401, 'locked account refuses even the right password');
    assert.match(res.text, /locked/i);
    const events = srv.db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE event = 'account_locked'").get().n;
    assert.ok(events >= 1, 'lockout recorded in audit log');
  });

  it('rate-limits repeated login attempts from one IP address (HTTP 429)', async () => {
    const small = await startServer({ loginRateLimit: 3 });
    try {
      const c = new Client(small.port);
      const statuses = [];
      for (let i = 0; i < 5; i++) statuses.push((await c.login('nobody@example.com', 'whatever-123456')).status);
      assert.deepEqual(statuses.slice(0, 3), [401, 401, 401]);
      assert.equal(statuses[3], 429);
    } finally {
      await small.close();
    }
  });

  it('gives the same message for an unknown email and a wrong password (no account enumeration)', async () => {
    const c = new Client(srv.port);
    const unknown = await c.login('does-not-exist@example.com', 'some-password-123');
    const wrong = await c.login('bob@example.com', 'some-password-123');
    assert.match(unknown.text, /Invalid email or password/);
    assert.match(wrong.text, /Invalid email or password/);
  });
});

describe('SR-04 HTTPS and security headers', () => {
  it('redirects plain HTTP to HTTPS', async () => {
    const res = await httpGet(srv.httpPort, '/orders');
    assert.equal(res.status, 301);
    assert.match(res.headers.location, /^https:\/\/localhost:\d+\/orders$/);
  });

  it('sends HSTS, CSP, nosniff and anti-framing headers', async () => {
    const res = await new Client(srv.port).get('/');
    assert.match(res.headers['strict-transport-security'], /max-age=\d+; includeSubDomains/);
    assert.match(res.headers['content-security-policy'], /default-src 'self'/);
    assert.match(res.headers['content-security-policy'], /script-src 'self'/);
    assert.match(res.headers['content-security-policy'], /frame-ancestors 'none'/);
    assert.equal(res.headers['x-content-type-options'], 'nosniff');
    assert.equal(res.headers['x-frame-options'], 'DENY');
    assert.equal(res.headers['x-powered-by'], undefined, 'framework not advertised');
  });
});

describe('SR-05 Session security', () => {
  it('session cookie is Secure, HttpOnly and SameSite=Strict, with an expiry', async () => {
    const c = new Client(srv.port);
    await c.get('/login');
    const cookie = c.lastSetCookie.find((s) => s.startsWith('ssid='));
    assert.ok(cookie, 'session cookie set');
    assert.match(cookie, /; Secure/);
    assert.match(cookie, /; HttpOnly/);
    assert.match(cookie, /; SameSite=Strict/);
    assert.match(cookie, /; Expires=/);
  });

  it('a new session id is issued at login (prevents session fixation)', async () => {
    const c = new Client(srv.port);
    await c.get('/login');
    const before = c.cookies.ssid;
    await c.login('alice@example.com', PW_A);
    assert.ok(c.cookies.ssid && c.cookies.ssid !== before);
  });

  it('logout destroys the session', async () => {
    const c = await loggedIn('alice@example.com', PW_A);
    const stolen = c.cookies.ssid;
    const _csrf = await c.csrf('/');
    await c.post('/logout', { _csrf });
    const attacker = new Client(srv.port);
    attacker.cookies.ssid = stolen;
    const res = await attacker.get('/orders');
    assert.equal(res.status, 302, 'old session cookie no longer works');
    assert.equal(res.headers.location, '/login');
  });
});

describe('SR-06 / SR-07 / SR-08 Access control', () => {
  it('visitors are sent to the login page for private pages', async () => {
    const c = new Client(srv.port);
    for (const p of ['/orders', '/cart', '/checkout', '/account']) {
      const res = await c.get(p);
      assert.equal(res.status, 302, p);
      assert.equal(res.headers.location, '/login');
    }
  });

  it('SR-07: a customer cannot open another customer\'s order by changing the id in the URL', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const { order } = await placeOrder(alice);
    const own = await alice.get(`/orders/${order.id}`);
    assert.equal(own.status, 200);

    const bob = await loggedIn('bob@example.com', PW_B);
    const res = await bob.get(`/orders/${order.id}`);
    assert.equal(res.status, 404);
    assert.ok(!res.text.includes('KG 11 Ave'), 'no data leaked');
    const denied = srv.db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE event = 'access_denied'").get().n;
    assert.ok(denied >= 1, 'attempt recorded in audit log');
  });

  it('SR-08: a customer cannot open the admin panel', async () => {
    const bob = await loggedIn('bob@example.com', PW_B);
    for (const p of ['/admin', '/admin/products', '/admin/orders', '/admin/audit']) {
      const res = await bob.get(p);
      assert.equal(res.status, 403, p);
    }
    const _csrf = await bob.csrf('/');
    const res = await bob.post('/admin/products/1/toggle', { _csrf });
    assert.equal(res.status, 403);
    assert.equal(srv.db.prepare('SELECT active FROM products WHERE id = 1').get().active, 1);
  });

  it('SR-08: an administrator can open the admin panel', async () => {
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    const res = await admin.get('/admin');
    assert.equal(res.status, 200);
    assert.match(res.text, /Admin dashboard/);
    assert.equal(res.headers['cache-control'], 'no-store');
  });

  it('admins never see password hashes', async () => {
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    for (const p of ['/admin', '/admin/orders', '/admin/audit']) {
      const res = await admin.get(p);
      assert.ok(!/\$2[aby]\$/.test(res.text), `no bcrypt hash on ${p}`);
    }
  });
});

describe('SR-09 / SR-10 Injection', () => {
  it('SQL injection in the login form does not log in or show a database error', async () => {
    const c = new Client(srv.port);
    for (const email of ["' OR '1'='1", "admin@example.com'--", "' OR 1=1; DROP TABLE users; --"]) {
      const res = await c.login(email, "' OR '1'='1");
      assert.equal(res.status, 401);
      assert.ok(!/sqlite|syntax|SQL/i.test(res.text), 'no database error shown');
    }
    assert.ok(srv.db.prepare('SELECT COUNT(*) AS n FROM users').get().n > 0, 'users table still exists');
  });

  it('SQL injection in search is treated as plain text', async () => {
    const c = new Client(srv.port);
    const res = await c.get('/?q=' + encodeURIComponent("' OR 1=1 --"));
    assert.equal(res.status, 200);
    assert.match(res.text, /Showing 0 results/);
    assert.ok(!/sqlite|syntax/i.test(res.text));
  });

  it('SR-09: invalid input is rejected by the server (e.g. bad quantity, bad id)', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const _csrf = await alice.csrf('/');
    for (const quantity of ['-5', '1000', 'abc', '1.5']) {
      await alice.post('/cart/add', { _csrf, product_id: '2', quantity });
    }
    const cart = await alice.get('/cart');
    assert.ok(!cart.text.includes('Test Mouse'), 'no invalid quantity reached the cart');
    assert.equal((await alice.get('/orders/1%20OR%201=1')).status, 404);
  });
});

describe('SR-11 Cross-site scripting (XSS)', () => {
  it('script tags typed into fields are shown as text, not executed', async () => {
    const payload = '<script>alert(1)</script>';
    const c = new Client(srv.port);
    const res = await c.get('/?q=' + encodeURIComponent(payload));
    assert.ok(!res.text.includes(payload), 'raw script tag not in page');
    assert.ok(res.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'), 'shown escaped');

    const alice = await loggedIn('alice@example.com', PW_A);
    let _csrf = await alice.csrf('/');
    await alice.post('/cart/add', { _csrf, product_id: '1', quantity: '1' });
    _csrf = await alice.csrf('/checkout');
    const co = await alice.post('/checkout', { _csrf, shipping_name: 'Alice Uwase', shipping_address: `Street 1 ${payload} Kigali` });
    const ref = co.headers.location.split('/').pop();
    const order = srv.db.prepare('SELECT id FROM orders WHERE payment_ref = ?').get(ref);
    const page = await alice.get(`/orders/${order.id}`);
    assert.ok(!page.text.includes(payload));
    assert.ok(page.text.includes('&lt;script&gt;'));
  });
});

describe('SR-12 CSRF protection', () => {
  it('a form submitted without the CSRF token is rejected', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const res = await alice.post('/account/profile', { name: 'Hacked Name' });
    assert.equal(res.status, 403);
    const wrong = await alice.post('/account/profile', { name: 'Hacked Name', _csrf: 'a'.repeat(64) });
    assert.equal(wrong.status, 403);
    assert.equal(srv.db.prepare("SELECT name FROM users WHERE email = 'alice@example.com'").get().name, 'Alice Uwase');
  });

  it('a file upload without the CSRF token is rejected', async () => {
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    const res = await admin.postMultipart('/admin/products/new', { name: 'CSRF Product', description: '', price: '1', stock: '1' });
    assert.equal(res.status, 403);
    assert.equal(srv.db.prepare("SELECT COUNT(*) AS n FROM products WHERE name = 'CSRF Product'").get().n, 0);
  });
});

describe('SR-13 Server-side prices', () => {
  it('a price sent by the browser is ignored; the total comes from the database', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const { order } = await placeOrder(alice, { productId: 1, quantity: 2, extra: { price: '1', total: '1', unit_price: '1' } });
    assert.equal(order.total, 2 * 50000);
    const item = srv.db.prepare('SELECT unit_price FROM order_items WHERE order_id = ?').get(order.id);
    assert.equal(item.unit_price, 50000);
  });
});

describe('SR-14 Payments', () => {
  it('a successful sandbox payment marks the order paid and no card number is stored or logged', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const { ref, order } = await placeOrder(alice, { productId: 2, quantity: 1 });
    const stockBefore = srv.db.prepare('SELECT stock FROM products WHERE id = 2').get().stock;
    await pay(alice, ref, '4242 4242 4242 4242');
    assert.equal(srv.db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status, 'paid');
    assert.equal(srv.db.prepare('SELECT stock FROM products WHERE id = 2').get().stock, stockBefore - 1);

    srv.db.pragma('wal_checkpoint(FULL)');
    const dbFile = fs.readFileSync(srv.config.dbPath);
    assert.ok(!dbFile.includes(Buffer.from('4242424242424242')), 'card number not in database');
    const logs = fs.readdirSync(srv.config.logDir).map((f) => fs.readFileSync(path.join(srv.config.logDir, f), 'utf8')).join('');
    assert.ok(!logs.includes('4242424242424242') && !logs.includes('4242 4242'), 'card number not in logs');
    for (const t of ['users', 'orders', 'order_items', 'gateway_sessions']) {
      const cols = srv.db.prepare(`PRAGMA table_info(${t})`).all().map((c) => c.name);
      assert.ok(!cols.some((c) => /card|cvc|cvv/.test(c)), `no card columns in ${t}`);
    }
  });

  it('a declined payment never confirms the order (fail-safe default)', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const { ref, order } = await placeOrder(alice);
    await pay(alice, ref, '4000 0000 0000 0002');
    assert.equal(srv.db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status, 'payment_failed');
  });

  it('a forged "payment succeeded" response is rejected', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const { ref, order } = await placeOrder(alice);
    const res = await alice.get(`/payment/return?ref=${ref}&status=succeeded&sig=${'0'.repeat(64)}`);
    assert.equal(res.status, 400);
    assert.equal(srv.db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status, 'pending_payment');
    assert.ok(srv.db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE event = 'payment_signature_invalid'").get().n >= 1);
  });
});

describe('SR-15 Generic error messages', () => {
  it('error pages show no stack traces or technical details', async () => {
    const c = new Client(srv.port);
    const res = await c.get('/products/99999');
    assert.equal(res.status, 404);
    assert.ok(!/at .*\.js:\d+|Error:|stack/i.test(res.text));
    const big = await c.post('/login', { email: 'x'.repeat(30000), password: 'x' });
    assert.ok(big.status >= 400 && big.status < 500);
    assert.ok(!/at .*\.js:\d+|PayloadTooLarge|stack/i.test(big.text));
  });
});

describe('SR-16 Audit log', () => {
  it('records security events and the hash chain verifies', async () => {
    const events = srv.db.prepare('SELECT DISTINCT event FROM audit_log').all().map((r) => r.event);
    for (const e of ['login_success', 'login_failed', 'register', 'order_created', 'payment_success', 'csrf_rejected']) {
      assert.ok(events.includes(e), `${e} logged`);
    }
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    const res = await admin.get('/admin/audit');
    assert.match(res.text, /Integrity check passed/);
  });

  it('audit entries cannot be changed or deleted', () => {
    assert.throws(() => srv.db.prepare("UPDATE audit_log SET event = 'nothing' WHERE id = 1").run(), /append-only/);
    assert.throws(() => srv.db.prepare('DELETE FROM audit_log WHERE id = 1').run(), /append-only/);
  });
});

describe('SR-17 File uploads', () => {
  it('rejects a script disguised as an image and accepts a real PNG', async () => {
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    let _csrf = await admin.csrf('/admin/products/new');
    const bad = await admin.postMultipart(
      '/admin/products/new',
      { _csrf, name: 'Evil Product', description: '', price: '100', stock: '1' },
      { filename: 'shell.php.png', contentType: 'image/png', content: Buffer.from('<?php system($_GET["c"]); ?>') }
    );
    assert.equal(bad.status, 400);
    assert.match(bad.text, /Only PNG, JPEG or WebP/);
    assert.equal(srv.db.prepare("SELECT COUNT(*) AS n FROM products WHERE name = 'Evil Product'").get().n, 0);

    // 1x1 transparent PNG
    const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==', 'base64');
    _csrf = await admin.csrf('/admin/products/new');
    const good = await admin.postMultipart(
      '/admin/products/new',
      { _csrf, name: 'Good Product', description: 'Fine', price: '100', stock: '1' },
      { filename: 'photo.png', contentType: 'image/png', content: png }
    );
    assert.equal(good.status, 302);
    const { image } = srv.db.prepare("SELECT image FROM products WHERE name = 'Good Product'").get();
    assert.match(image, /^[a-f0-9]{32}\.png$/, 'stored under a new random name');
    const served = await admin.get(`/images/${image}`);
    assert.equal(served.status, 200);
    assert.equal(served.headers['content-type'], 'image/png');
  });

  it('rejects files over the size limit', async () => {
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    const _csrf = await admin.csrf('/admin/products/new');
    const huge = Buffer.concat([Buffer.from('89504e470d0a1a0a', 'hex'), Buffer.alloc(3 * 1024 * 1024)]);
    const res = await admin.postMultipart('/admin/products/new', { _csrf, name: 'Huge Product', description: '', price: '1', stock: '1' }, { filename: 'big.png', contentType: 'image/png', content: huge });
    assert.equal(res.status, 400);
    assert.match(res.text, /too large/);
  });

  it('image route refuses path traversal', async () => {
    const c = new Client(srv.port);
    for (const p of ['/images/..%2F..%2Fpackage.json', '/images/..%2Fdata%2Ftest.db', '/images/x.php']) {
      assert.equal((await c.get(p)).status, 404, p);
    }
  });
});

describe('SR-19 Secrets', () => {
  it('the app refuses to start without strong secrets', () => {
    const { buildConfig } = require('../src/config');
    assert.throws(() => buildConfig({ sessionSecret: '', paymentSecret: 'x'.repeat(40) }), /SESSION_SECRET/);
    assert.throws(() => buildConfig({ sessionSecret: 'x'.repeat(40), paymentSecret: 'short' }), /PAYMENT_SECRET/);
  });

  it('no secrets are hard-coded in the source code', () => {
    const files = [];
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).forEach((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : files.push(path.join(d, e.name))));
    walk(path.join(__dirname, '..', 'src'));
    const env = fs.existsSync(path.join(__dirname, '..', '.env')) ? fs.readFileSync(path.join(__dirname, '..', '.env'), 'utf8') : '';
    const secrets = [...env.matchAll(/^(?:SESSION|PAYMENT)_SECRET=(.+)$/gm)].map((m) => m[1].trim());
    for (const f of files) {
      const content = fs.readFileSync(f, 'utf8');
      for (const s of secrets) assert.ok(!content.includes(s), `secret found in ${f}`);
      assert.ok(!/secret\s*[:=]\s*['"][^'"]{16,}['"]/i.test(content), `hard-coded secret-like value in ${f}`);
    }
  });
});

describe('Password reset and change', () => {
  it('reset link is single-use and changing the password ends other sessions', async () => {
    await srv.createUser('dave@example.com', 'old-password-cat-11', 'customer', 'Dave Habimana');
    const otherDevice = await loggedIn('dave@example.com', 'old-password-cat-11');

    const c = new Client(srv.port);
    let _csrf = await c.csrf('/forgot-password');
    const res = await c.post('/forgot-password', { _csrf, email: 'dave@example.com' });
    assert.match(res.text, /If an account exists/);
    const outbox = fs.readFileSync(path.join(srv.config.logDir, 'outbox.log'), 'utf8');
    const token = outbox.trim().split('\n').pop().match(/reset-password\/([a-f0-9]{64})/)[1];
    assert.ok(!srv.db.prepare('SELECT 1 FROM password_resets WHERE token_hash = ?').get(token), 'token stored only as a hash');

    _csrf = await c.csrf(`/reset-password/${token}`);
    const done = await c.post(`/reset-password/${token}`, { _csrf, password: 'new-password-dog-22', confirm: 'new-password-dog-22' });
    assert.equal(done.status, 302);
    assert.equal((await c.get(`/reset-password/${token}`)).status, 400, 'link cannot be reused');

    const after = await otherDevice.get('/orders');
    assert.equal(after.status, 302, 'old session ended after password reset');
    assert.equal((await new Client(srv.port).login('dave@example.com', 'new-password-dog-22')).status, 302);
  });

  it('unknown email gets the same reset response (no enumeration)', async () => {
    const c = new Client(srv.port);
    const _csrf = await c.csrf('/forgot-password');
    const res = await c.post('/forgot-password', { _csrf, email: 'nobody-here@example.com' });
    assert.match(res.text, /If an account exists/);
  });
});

describe('Functional flow', () => {
  it('admin can move a paid order to shipped and delivered, but not backwards', async () => {
    const alice = await loggedIn('alice@example.com', PW_A);
    const { ref, order } = await placeOrder(alice);
    await pay(alice, ref, '4242424242424242');
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    let _csrf = await admin.csrf(`/admin/orders/${order.id}`);
    await admin.post(`/admin/orders/${order.id}/status`, { _csrf, status: 'shipped' });
    _csrf = await admin.csrf(`/admin/orders/${order.id}`);
    await admin.post(`/admin/orders/${order.id}/status`, { _csrf, status: 'pending_payment' });
    assert.equal(srv.db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status, 'shipped');
    _csrf = await admin.csrf(`/admin/orders/${order.id}`);
    await admin.post(`/admin/orders/${order.id}/status`, { _csrf, status: 'delivered' });
    assert.equal(srv.db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status, 'delivered');
    const mine = await alice.get('/orders');
    assert.match(mine.text, /delivered/);
  });
});

describe('Registration does not reveal existing accounts', () => {
  // CSRF tokens differ per visitor; everything else on the page must match.
  const normalise = (html) => html.replace(/value="[a-f0-9]{64}"/g, 'value="TOKEN"');

  it('a registered and a new email get exactly the same response, and the existing account is untouched', async () => {
    const hashBefore = srv.db.prepare("SELECT password_hash FROM users WHERE email = 'bob@example.com'").get().password_hash;

    const c1 = new Client(srv.port);
    const existing = await register(c1, { name: 'Bob Mugisha', email: 'bob@example.com', password: 'attacker-chosen-pass-55' });
    const c2 = new Client(srv.port);
    const fresh = await register(c2, { name: 'Nadia Uwera', email: 'nadia@example.com', password: 'tall-green-tree-48' });

    assert.equal(existing.status, 302);
    assert.equal(fresh.status, 302);
    assert.equal(existing.headers.location, fresh.headers.location);
    assert.equal(existing.headers.location, '/register/check-email');
    const page1 = await c1.get(existing.headers.location);
    const page2 = await c2.get(fresh.headers.location);
    assert.equal(normalise(page1.text), normalise(page2.text), 'same page for both');

    assert.equal(srv.db.prepare("SELECT COUNT(*) AS n FROM users WHERE email = 'bob@example.com'").get().n, 1);
    assert.equal(srv.db.prepare("SELECT password_hash FROM users WHERE email = 'bob@example.com'").get().password_hash, hashBefore, 'password not changed');
    assert.match(lastEmailTo('bob@example.com'), /already have one/, 'the real owner is told by email');
    assert.ok(!/confirm-email/.test(lastEmailTo('bob@example.com')), 'no confirmation link for an existing account');
    assert.match(lastEmailTo('nadia@example.com'), /confirm-email\/[a-f0-9]{64}/);
  });

  it('the account is created only when the emailed link is confirmed, and the link works once', async () => {
    const c = new Client(srv.port);
    const email = 'erin@example.com';
    await register(c, { name: 'Erin Mukamana', email, password: 'quiet-lake-stone-29' });
    assert.equal(srv.db.prepare('SELECT COUNT(*) AS n FROM users WHERE email = ?').get(email).n, 0, 'no account before confirmation');

    const token = lastEmailTo(email).match(/confirm-email\/([a-f0-9]{64})/)[1];
    assert.ok(!srv.db.prepare('SELECT 1 FROM pending_registrations WHERE token_hash = ?').get(token), 'token stored only as a hash');
    const page = await c.get(`/confirm-email/${token}`);
    assert.equal(page.status, 200);
    assert.equal(srv.db.prepare('SELECT COUNT(*) AS n FROM users WHERE email = ?').get(email).n, 0, 'opening the link alone creates nothing');

    const _csrf = await c.csrf(`/confirm-email/${token}`);
    const done = await c.post(`/confirm-email/${token}`, { _csrf });
    assert.equal(done.status, 302);
    assert.equal(done.headers.location, '/login');
    assert.equal(srv.db.prepare('SELECT role FROM users WHERE email = ?').get(email).role, 'customer');
    assert.equal((await new Client(srv.port).login(email, 'quiet-lake-stone-29')).status, 302, 'new account can log in');

    assert.equal((await c.get(`/confirm-email/${token}`)).status, 400, 'link cannot be reused');
    assert.equal((await c.post(`/confirm-email/${token}`, { _csrf })).status, 400);
    assert.equal((await c.get(`/confirm-email/${'a'.repeat(64)}`)).status, 400, 'made-up link refused');
  });
});

describe('Audit log privacy', () => {
  it('a failed login for an unknown email stores a fingerprint, never the typed text', async () => {
    const typed = 'my-secret-password-typed-here-83'; // e.g. a password typed into the email field
    const c = new Client(srv.port);
    await c.login(typed, 'anything-12345');
    await c.login(typed, 'anything-12345');
    await c.login('someone-else@example.com', 'anything-12345');

    assert.equal(srv.db.prepare('SELECT COUNT(*) AS n FROM audit_log WHERE details LIKE ?').get(`%${typed}%`).n, 0, 'typed text not stored');
    assert.equal(srv.db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE details LIKE '%someone-else%'").get().n, 0);
    const [a, b, other] = auditDetails('login_failed').slice(-3).map((d) => JSON.parse(d).emailFingerprint);
    assert.match(a, /^[a-f0-9]{16}$/);
    assert.equal(a, b, 'same input gives the same fingerprint, so attempts can be linked');
    assert.notEqual(a, other);
  });

  it('events about known accounts identify them by user id and carry no email address', async () => {
    // By now the suite has logged registrations, failed logins, lockouts and
    // password resets for many @example.com accounts.
    for (const e of ['register', 'login_failed', 'account_locked', 'login_blocked_locked', 'registration_existing_email', 'registration_requested']) {
      assert.ok(auditDetails(e).length > 0, `${e} was logged`);
    }
    const withEmail = srv.db.prepare("SELECT event, details FROM audit_log WHERE details LIKE '%@%'").all();
    assert.deepEqual(withEmail, [], 'no email address anywhere in the audit log');
    const locked = srv.db.prepare("SELECT user_id FROM audit_log WHERE event = 'account_locked'").get();
    assert.ok(locked.user_id, 'known account identified by user id');
  });
});

describe('Account deletion', () => {
  async function deleteAccount(client, password) {
    const _csrf = await client.csrf('/account');
    return client.post('/account/delete', { _csrf, current: password });
  }

  it('the wrong password is refused and nothing changes', async () => {
    const id = await srv.createUser('frank@example.com', 'frank-river-boat-31', 'customer', 'Frank Nshuti');
    const frank = await loggedIn('frank@example.com', 'frank-river-boat-31');
    const res = await deleteAccount(frank, 'not-my-password-1');
    assert.equal(res.status, 400);
    assert.match(res.text, /password is not correct/);
    const row = srv.db.prepare('SELECT email, deleted_at FROM users WHERE id = ?').get(id);
    assert.equal(row.email, 'frank@example.com');
    assert.equal(row.deleted_at, null);
    assert.equal((await frank.get('/account')).status, 200, 'still logged in');
  });

  it('anonymises personal data, ends every session, and keeps the audit log intact', async () => {
    const email = 'grace@example.com';
    const password = 'grace-hill-lamp-64';
    const id = await srv.createUser(email, password, 'customer', 'Grace Uwimana');
    const laptop = await loggedIn(email, password);
    const phone = await loggedIn(email, password);
    const { order } = await placeOrder(laptop); // unpaid, with name and address
    const anon = new Client(srv.port);
    const _csrf = await anon.csrf('/forgot-password');
    await anon.post('/forgot-password', { _csrf, email });
    assert.ok(srv.db.prepare('SELECT COUNT(*) AS n FROM password_resets WHERE user_id = ?').get(id).n > 0);
    const auditRowsBefore = srv.db.prepare('SELECT COUNT(*) AS n FROM audit_log').get().n;

    const res = await deleteAccount(laptop, password);
    assert.equal(res.status, 200);
    assert.match(res.text, /Your account has been deleted/);

    const user = srv.db.prepare('SELECT * FROM users WHERE id = ?').get(id);
    assert.equal(user.email, `deleted-${id}@invalid`);
    assert.equal(user.name, 'Deleted user');
    assert.ok(user.deleted_at);
    assert.equal(await verifyPassword(password, user.password_hash), false, 'old password no longer matches');
    assert.equal(srv.db.prepare('SELECT COUNT(*) AS n FROM users WHERE email = ? OR name LIKE ?').get(email, '%Grace%').n, 0);

    const after = srv.db.prepare('SELECT * FROM orders WHERE id = ?').get(order.id);
    assert.equal(after.status, 'cancelled', 'unpaid order cancelled');
    assert.equal(after.shipping_name, 'Deleted user');
    assert.equal(after.shipping_address, '[removed]');
    assert.equal(after.total, order.total, 'order amount kept as a financial record');
    assert.equal(srv.db.prepare('SELECT COUNT(*) AS n FROM password_resets WHERE user_id = ?').get(id).n, 0);
    assert.equal(srv.db.prepare("SELECT COUNT(*) AS n FROM app_sessions WHERE json_extract(data, '$.user.id') = ?").get(id).n, 0);

    // Logged out everywhere, and the old login no longer works.
    for (const device of [laptop, phone]) {
      const r = await device.get('/orders');
      assert.equal(r.status, 302);
      assert.equal(r.headers.location, '/login');
    }

    // Audit log: one entry added, nothing changed or removed, chain intact.
    assert.equal(srv.db.prepare('SELECT COUNT(*) AS n FROM audit_log').get().n, auditRowsBefore + 1);
    const last = srv.db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT 1').get();
    assert.equal(last.event, 'account_deleted');
    assert.equal(last.user_id, id);
    assert.ok(createAudit(srv.db).verify().ok, 'hash chain still verifies');

    assert.equal((await new Client(srv.port).login(email, password)).status, 401, 'cannot log in any more');
  });

  it('administrators, and customers with orders still on their way, cannot delete their account', async () => {
    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    const refused = await deleteAccount(admin, PW_ADMIN);
    assert.equal(refused.status, 400);
    assert.match(refused.text, /Administrator accounts cannot be deleted/);
    assert.equal(srv.db.prepare("SELECT deleted_at FROM users WHERE email = 'admin@example.com'").get().deleted_at, null);

    const id = await srv.createUser('henry@example.com', 'henry-sun-road-77', 'customer', 'Henry Kalisa');
    const henry = await loggedIn('henry@example.com', 'henry-sun-road-77');
    const { ref, order } = await placeOrder(henry);
    await pay(henry, ref, '4242 4242 4242 4242');
    assert.equal(srv.db.prepare('SELECT status FROM orders WHERE id = ?').get(order.id).status, 'paid');
    const res = await deleteAccount(henry, 'henry-sun-road-77');
    assert.equal(res.status, 400);
    assert.match(res.text, /delivered or cancelled/);
    const row = srv.db.prepare('SELECT email, deleted_at FROM users WHERE id = ?').get(id);
    assert.equal(row.email, 'henry@example.com');
    assert.equal(row.deleted_at, null);
    assert.equal(srv.db.prepare('SELECT shipping_address FROM orders WHERE id = ?').get(order.id).shipping_address, 'KG 11 Ave, Kigali, Rwanda');
    assert.ok(auditDetails('account_delete_refused').length >= 2);
  });
});

describe('SR-05 Session timeout message', () => {
  it('after the idle timeout the user is told their session expired, once', async () => {
    const c = await loggedIn('alice@example.com', PW_A);
    const hint = c.lastSetCookie.find((s) => s.startsWith('ss_active='));
    assert.ok(hint, 'hint cookie set at login');
    assert.match(hint, /^ss_active=1;/, 'holds nothing but "1"');
    assert.match(hint, /; HttpOnly/);
    assert.match(hint, /; Secure/);
    assert.match(hint, /; SameSite=Strict/);

    // What the browser does when the 30-minute session cookie expires.
    delete c.cookies.ssid;
    const res = await c.get('/orders');
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, '/login');
    const login = await c.get('/login');
    assert.match(login.text, /Your session expired after 30 minutes without activity/);
    const again = await c.get('/login');
    assert.ok(!/session expired/.test(again.text), 'message shown only once');
  });

  it('a normal logout does not say the session expired', async () => {
    const c = await loggedIn('alice@example.com', PW_A);
    const _csrf = await c.csrf('/');
    await c.post('/logout', { _csrf });
    assert.equal(c.cookies.ss_active, undefined, 'hint cleared at logout');
    await c.get('/orders');
    const login = await c.get('/login');
    assert.match(login.text, /Please log in to continue/);
    assert.ok(!/session expired/.test(login.text));
  });
});

describe('Two-factor authentication for administrators (ADR-15)', () => {
  it('TOTP codes match the RFC 6238 test vectors', () => {
    const secret = Buffer.from('12345678901234567890'); // RFC 6238 Appendix B, SHA-1
    assert.equal(hotp(secret, timeStep(59 * 1000), 8), '94287082');
    assert.equal(hotp(secret, timeStep(1111111109 * 1000), 8), '07081804');
    assert.equal(hotp(secret, timeStep(2000000000 * 1000), 8), '69279037');
    assert.deepEqual(base32Decode(base32Encode(secret)), secret);
    const step = timeStep(59 * 1000);
    assert.equal(verifyTotp(secret, hotp(secret, step), { nowMs: 59 * 1000 }), step);
    assert.equal(verifyTotp(secret, hotp(secret, step), { nowMs: 59 * 1000, lastStep: step }), null, 'a used code is refused');
    assert.equal(verifyTotp(secret, hotp(secret, step + 5), { nowMs: 59 * 1000 }), null, 'a code from the wrong time is refused');
  });

  it('a correct admin password alone does not open the admin area', async () => {
    const c = new Client(srv.port);
    const res = await c.login('admin@example.com', PW_ADMIN);
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, '/login/2fa');
    const admin = await c.get('/admin');
    assert.equal(admin.status, 302, 'no admin access before the second step');
    assert.equal(admin.headers.location, '/login');
  });

  it('a wrong code is refused and audited; the right code logs in; a used code cannot be replayed', async () => {
    const c = new Client(srv.port);
    await c.login('admin@example.com', PW_ADMIN);
    let _csrf = await c.csrf('/login/2fa');
    const wrong = await c.post('/login/2fa', { _csrf, code: '000000' === currentCode(srv, 'admin@example.com') ? '111111' : '000000' });
    assert.equal(wrong.status, 401);
    assert.match(wrong.text, /code is not correct/);
    assert.ok(auditDetails('mfa_failed').length >= 1);

    srv.db.prepare("UPDATE users SET totp_last_step = 0 WHERE email = 'admin@example.com'").run();
    const code = currentCode(srv, 'admin@example.com');
    _csrf = await c.csrf('/login/2fa');
    const ok = await c.post('/login/2fa', { _csrf, code });
    assert.equal(ok.status, 302);
    assert.equal(ok.headers.location, '/admin');
    assert.equal((await c.get('/admin')).status, 200);
    const last = srv.db.prepare("SELECT details FROM audit_log WHERE event = 'login_success' ORDER BY id DESC LIMIT 1").get();
    assert.deepEqual(JSON.parse(last.details), { mfa: 'totp' });

    // Someone who saw that code tries to use it again within its 30 seconds.
    const replay = new Client(srv.port);
    await replay.login('admin@example.com', PW_ADMIN);
    _csrf = await replay.csrf('/login/2fa');
    assert.equal((await replay.post('/login/2fa', { _csrf, code })).status, 401, 'same code refused the second time');
    srv.db.prepare("UPDATE users SET failed_logins = 0 WHERE email = 'admin@example.com'").run();
  });

  it('a new admin must set up 2FA first; the secret is stored encrypted and recovery codes hashed', async () => {
    const email = 'newadmin@example.com';
    const password = 'admin-violet-river-41';
    await srv.createUser(email, password, 'admin', 'New Admin', { enrol2fa: false });
    const c = new Client(srv.port);
    const res = await c.login(email, password);
    assert.equal(res.headers.location, '/login/2fa/setup');
    assert.equal((await c.get('/admin')).status, 302, 'no admin access before setup');

    const page = await c.get('/login/2fa/setup');
    const key = page.text.match(/id="totp-secret"[^>]*>([A-Z2-7 ]+)</)[1].replace(/ /g, '');
    const secret = base32Decode(key);
    let _csrf = await c.csrf('/login/2fa/setup');
    assert.equal((await c.post('/login/2fa/setup', { _csrf, code: '12345' })).status, 401, 'bad code refused');

    _csrf = await c.csrf('/login/2fa/setup');
    const done = await c.post('/login/2fa/setup', { _csrf, code: hotp(secret, timeStep()) });
    assert.equal(done.status, 200);
    assert.equal(done.headers['cache-control'], 'no-store');
    const codes = [...done.text.matchAll(/<code>([A-Z2-7]{5}-[A-Z2-7]{5})<\/code>/g)].map((m) => m[1]);
    assert.equal(codes.length, 10, 'ten recovery codes shown once');
    assert.equal((await c.get('/admin')).status, 200, 'logged in after setup');

    const row = srv.db.prepare('SELECT id, totp_secret FROM users WHERE email = ?').get(email);
    assert.match(row.totp_secret, /^v1:/);
    assert.ok(!row.totp_secret.includes(key), 'secret not stored in plain text');
    const stored = srv.db.prepare('SELECT code_hash FROM mfa_recovery_codes WHERE user_id = ?').all(row.id).map((r) => r.code_hash);
    assert.equal(stored.length, 10);
    assert.ok(codes.every((cd) => !stored.includes(cd)), 'recovery codes stored only as hashes');

    // Knowing the password is not enough to replace the authenticator.
    const attacker = new Client(srv.port);
    const again = await attacker.login(email, password);
    assert.equal(again.headers.location, '/login/2fa');
    const setup = await attacker.get('/login/2fa/setup');
    assert.equal(setup.status, 302);
    assert.equal(setup.headers.location, '/login/2fa');

    // A recovery code works once.
    let _c = await attacker.csrf('/login/2fa');
    const viaCode = await attacker.post('/login/2fa', { _csrf: _c, code: codes[0].toLowerCase() });
    assert.equal(viaCode.status, 302);
    assert.equal((await attacker.get('/admin')).status, 200);
    const reuse = new Client(srv.port);
    await reuse.login(email, password);
    _c = await reuse.csrf('/login/2fa');
    assert.equal((await reuse.post('/login/2fa', { _csrf: _c, code: codes[0] })).status, 401, 'recovery code used only once');
  });

  it('wrong codes count towards the account lockout', async () => {
    const email = 'lockadmin@example.com';
    const password = 'admin-amber-field-63';
    await srv.createUser(email, password, 'admin', 'Lock Admin');
    const c = new Client(srv.port);
    await c.login(email, password);
    let last;
    for (let i = 0; i < 5; i++) {
      const _csrf = await c.csrf('/login/2fa').catch(() => null);
      if (!_csrf) break;
      last = await c.post('/login/2fa', { _csrf, code: String(100000 + i) === currentCode(srv, email) ? '999999' : String(100000 + i) });
    }
    assert.equal(last.status, 302, 'pending login ended');
    assert.equal(last.headers.location, '/login');
    assert.ok(srv.db.prepare('SELECT locked_until FROM users WHERE email = ?').get(email).locked_until > Date.now(), 'account locked');
    const retry = await new Client(srv.port).login(email, password);
    assert.equal(retry.status, 401, 'right password refused while locked');
  });

  it('customers are not asked for a second factor', async () => {
    const c = new Client(srv.port);
    const res = await c.login('alice@example.com', PW_A);
    assert.equal(res.headers.location, '/');
  });
});

describe('Security alerts (OWASP A09:2025)', () => {
  it('admin pages show alerts for repeated failed logins and lockouts, and none before', async () => {
    const fresh = await startServer();
    try {
      await fresh.createUser('admin@example.com', PW_ADMIN, 'admin', 'Shop Admin');
      await fresh.createUser('ivan@example.com', 'ivan-cloud-door-58', 'customer', 'Ivan Habimana');
      const admin = await loggedIn('admin@example.com', PW_ADMIN, fresh);
      assert.match((await admin.get('/admin')).text, /No security alerts/);

      const attacker = new Client(fresh.port);
      for (let i = 0; i < 5; i++) await attacker.login('ivan@example.com', `guess-number-${i}`);

      for (const p of ['/admin', '/admin/audit']) {
        const page = await admin.get(p);
        assert.match(page.text, /5 failed logins from (::ffff:)?127\.0\.0\.1 in the last 15 minutes/, p);
        assert.match(page.text, /Accounts locked after repeated failed logins: 1 in the last 24 hours/, p);
        assert.ok(!/No security alerts/.test(page.text), p);
      }

      // Working out alerts only reads the log: nothing is added or changed.
      const rows = fresh.db.prepare('SELECT COUNT(*) AS n FROM audit_log').get().n;
      await admin.get('/admin/audit');
      assert.equal(fresh.db.prepare('SELECT COUNT(*) AS n FROM audit_log').get().n, rows);
      assert.ok(createAudit(fresh.db).verify().ok);
    } finally {
      await fresh.close();
    }
  });
});

describe('Storefront features (filters, wishlist, reviews)', () => {
  it('SR-09/SR-10: catalogue filters only accept whitelisted or numeric values', async () => {
    const c = new Client(srv.port);
    const evil = await c.get('/?cat=' + encodeURIComponent("x' OR 1=1 --") + '&sort=' + encodeURIComponent('name; DROP TABLE products') + '&min=abc&max=-5');
    assert.equal(evil.status, 200);
    assert.ok(!/sqlite|syntax/i.test(evil.text), 'no database error shown');
    assert.ok(evil.text.includes('Test Keyboard') && evil.text.includes('Test Mouse'), 'invalid filters are ignored, not executed');
    assert.ok(srv.db.prepare('SELECT COUNT(*) AS n FROM products').get().n >= 2, 'products table intact');

    const expensive = await c.get('/?min=20000');
    assert.ok(expensive.text.includes('Test Keyboard') && !expensive.text.includes('Test Mouse'), 'price filter works');
    const sorted = await c.get('/?sort=price-asc');
    assert.ok(sorted.text.indexOf('Test Mouse') < sorted.text.indexOf('Test Keyboard'), 'cheapest first');
  });

  it('wishlist changes need a CSRF token and only redirect to pages on this site', async () => {
    const c = new Client(srv.port);
    assert.equal((await c.post('/wishlist/toggle', { product_id: '1' })).status, 403, 'no token, no change');
    const _csrf = await c.csrf('/');
    for (const target of ['//evil.example/', 'https://evil.example/', '/\\evil.example', 'javascript:alert(1)']) {
      const res = await c.post('/wishlist/toggle', { _csrf, product_id: '1', return_to: target });
      assert.equal(res.status, 302);
      assert.equal(res.headers.location, '/wishlist', `open redirect blocked for ${target}`);
    }
    const ok = await c.post('/wishlist/toggle', { _csrf, product_id: '2', return_to: '/products/2' });
    assert.equal(ok.headers.location, '/products/2');
    assert.ok((await c.get('/wishlist')).text.includes('Test Mouse'), 'saved item is listed');
  });

  it('only logged-in customers can review; ratings are validated and comments escaped (SR-08, SR-09, SR-11)', async () => {
    const count = () => srv.db.prepare('SELECT COUNT(*) AS n FROM product_reviews').get().n;
    const before = count();

    const visitor = new Client(srv.port);
    const vToken = await visitor.csrf('/products/1');
    const anon = await visitor.post('/reviews/1', { _csrf: vToken, rating: '5', comment: 'great' });
    assert.equal(anon.headers.location, '/login', 'visitors must log in');

    const admin = await loggedIn('admin@example.com', PW_ADMIN);
    const aToken = await admin.csrf('/admin');
    assert.equal((await admin.post('/reviews/1', { _csrf: aToken, rating: '5' })).status, 403, 'admins cannot post reviews');

    const bob = await loggedIn('bob@example.com', PW_B);
    let _csrf = await bob.csrf('/products/1');
    for (const rating of ['0', '6', 'abc', '4.5']) await bob.post('/reviews/1', { _csrf, rating, comment: 'x' });
    assert.equal(count(), before, 'invalid ratings are rejected');

    const payload = '<img src=x onerror=alert(1)>';
    await bob.post('/reviews/1', { _csrf, rating: '4', comment: `Nice ${payload}` });
    await bob.post('/reviews/1', { _csrf, rating: '5', comment: `Even better ${payload}` });
    assert.equal(count(), before + 1, 'one review per customer (second post updates it)');
    const page = await bob.get('/products/1');
    assert.ok(!page.text.includes(payload) && page.text.includes('&lt;img src=x onerror=alert(1)&gt;'), 'comment shown escaped');
    assert.ok(auditDetails('review_posted').length >= 2, 'reviews are audit-logged');
  });
});
