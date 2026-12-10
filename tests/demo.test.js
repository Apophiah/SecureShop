'use strict';
/** Tests for the public online demo (src/demo.js, api/index.js). */
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const { createDemoApp } = require('../src/demo');
const { startServer, Client } = require('./helpers');

/** Plain HTTP client that sends the headers Vercel's proxy adds. */
class ProxyClient extends Client {
  request(method, path, { body, headers = {} } = {}) {
    return new Promise((resolve, reject) => {
      const req = http.request({ host: '127.0.0.1', port: this.port, method, path,
        headers: { 'x-forwarded-proto': 'https', 'x-forwarded-for': '203.0.113.9', cookie: this.cookieHeader(), ...headers } }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          for (const c of res.headers['set-cookie'] || []) {
            const [pair] = c.split(';');
            const i = pair.indexOf('=');
            this.cookies[pair.slice(0, i)] = pair.slice(i + 1);
          }
          resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString('utf8') });
        });
      });
      req.on('error', reject);
      if (body) req.write(body);
      req.end();
    });
  }

  async tryDemo() {
    const _csrf = await this.csrf('/login');
    const res = await this.post('/demo-login', { _csrf });
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, '/');
  }
}

describe('Online demo', () => {
  let app;
  let server;
  let port;

  before(async () => {
    app = createDemoApp({ bcryptRounds: 10 });
    server = http.createServer(app);
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });
  after(async () => {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    app.locals.sessionStore.close();
    app.locals.db.close();
  });

  it('shows the full catalogue, product photos and the demo notice', async () => {
    const c = new ProxyClient(port);
    const home = await c.get('/');
    assert.equal(home.status, 200);
    assert.match(home.text, /Do not enter real personal or card details/);
    const image = home.text.match(/\/images\/[a-f0-9]{32}\.jpg/)[0];
    const res = await c.get(image);
    assert.equal(res.status, 200);
    assert.equal(res.headers['content-type'], 'image/jpeg');
  });

  it('lets a visitor try the demo and pay with the sandbox card', async () => {
    const c = new ProxyClient(port);
    await c.tryDemo();
    let _csrf = await c.csrf('/');
    const id = String(app.locals.db.prepare('SELECT id FROM products WHERE stock > 0').get().id);
    await c.post('/cart/add', { _csrf, product_id: id, quantity: '1' });
    _csrf = await c.csrf('/checkout');
    let res = await c.post('/checkout', { _csrf, shipping_name: 'Demo Visitor', shipping_address: 'KG 11 Ave, Kigali, Rwanda' });
    assert.equal(res.status, 302);
    const ref = res.headers.location.split('/').pop();
    _csrf = await c.csrf(res.headers.location);
    res = await c.post(`/sandbox-gateway/pay/${ref}`, { _csrf, card_number: '4242 4242 4242 4242', expiry: '12/30', cvc: '123' });
    while (res.status === 302 || res.status === 303) res = await c.get(res.headers.location.replace(/^https?:\/\/[^/]+/, ''));
    assert.equal(res.status, 200);
    assert.equal(app.locals.db.prepare('SELECT status FROM orders WHERE payment_ref = ?').get(ref).status, 'paid');
  });

  it('gives each visitor a separate account and keeps orders private (SR-07)', async () => {
    const other = new ProxyClient(port);
    await other.tryDemo();
    const order = app.locals.db.prepare('SELECT id FROM orders').get();
    assert.equal((await other.get(`/orders/${order.id}`)).status, 404);
  });

  it('has no administrator and keeps the staff area closed (SR-08)', async () => {
    assert.equal(app.locals.db.prepare("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'").get().n, 0);
    const c = new ProxyClient(port);
    await c.tryDemo();
    assert.equal((await c.get('/admin')).status, 403);
  });

  it('still requires a CSRF token (SR-12) and switches sign-up off', async () => {
    const c = new ProxyClient(port);
    await c.get('/');
    assert.equal((await c.post('/demo-login', {})).status, 403);
    const res = await c.get('/register');
    assert.equal(res.headers.location, '/login');
  });

  it('is off in the normal shop', async () => {
    const srv = await startServer();
    try {
      const c = new Client(srv.port);
      const _csrf = await c.csrf('/login');
      const res = await c.post('/demo-login', { _csrf });
      assert.equal(res.headers.location, '/login');
      assert.equal(srv.db.prepare('SELECT COUNT(*) AS n FROM users').get().n, 0);
      assert.doesNotMatch((await c.get('/')).text, /Online demo/);
    } finally {
      await srv.close();
    }
  });
});
