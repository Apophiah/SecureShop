# SecureShop: a secure e-commerce web application

SecureShop is a small online shop built to show how security is applied in every phase of the
Software Development Life Cycle (SDLC). The approach follows **Humayun et al. (2022)**, and the
threats come from **Aslan et al. (2023)**. Each security requirement **SR-01 to SR-22** from the
project plan is implemented in the code, marked with its SR number in comments, and checked by an
automated test.

- **Customers** can register, log in, browse and search products, use a cart, check out through a
  **sandbox** payment gateway and view their own orders.
- **Administrators** can manage products (including image upload), move orders through their
  statuses, and read a tamper-evident audit log.

Stack: Node.js + Express 5, server-rendered EJS templates and SQLite (better-sqlite3).

![SecureShop home page](docs/screenshots/00-storefront.jpg)

### Storefront features

- **33 products in 8 categories** (phones, computers, audio, wearables, gaming, cameras & drones,
  smart home, accessories) with real product photos, brands and discount prices.
- **Home page:** auto-playing hero carousel, category tiles, flash deals with a live countdown,
  promo banners, featured products, new arrivals and recently viewed items.
- **Search and filters:** search by name, brand or description; filter by category, price range,
  in-stock and on-sale; sort by price, newest, rating or biggest discount.
- **Product page:** zoom-on-hover image, quantity stepper, *Add to cart* and *Buy now*, related
  products and browsing history.
- **Wishlist** (works before logging in) and **customer reviews** with star ratings and a
  *Verified purchase* label for buyers.
- Animated SVG icons, scroll-reveal effects, dark / light mode and a responsive mobile menu.
- All of it runs under the same strict Content Security Policy: no inline scripts or styles, and
  every new form uses CSRF tokens and server-side validation.

---

## 1. Running it

**Requirements:** Node.js 20 or newer (an LTS version is recommended). Check with `node --version`.

```bash
npm install        # installs the exact pinned dependency versions
npm run setup      # creates .env with random secrets, a dev TLS certificate, the database,
                   # demo products, and an admin + demo customer with RANDOM passwords
npm start          # starts https://localhost:3443 (http://localhost:3000 redirects to HTTPS)
```

> **Save the two passwords that `npm run setup` prints.** They are shown only once and are stored only
> as bcrypt hashes. At the first admin login you set up **two-factor authentication**: install an
> authenticator app on your phone (Google Authenticator, Microsoft Authenticator, Aegis…), add the
> key shown, and save the 10 recovery codes. To start again from scratch, delete the `data/` folder and run `npm run setup`.

Open **https://localhost:3443**. The browser will warn that the certificate is not trusted, because
it is a self-signed development certificate. Choose *Advanced → Continue to localhost*. On a real
server you would use a trusted certificate (for example from Let's Encrypt), and the warning would
not appear.

**Test cards on the sandbox payment page:**

| Card number | Result |
|---|---|
| `4242 4242 4242 4242` | Payment succeeds |
| `4000 0000 0000 0002` | Payment is declined |

Use any future expiry date (e.g. `12/30`) and any 3-digit CVC.

**Emails** (sign-up confirmation links and password reset links) are written to `logs/outbox.log`
in development, so no email server is needed. A new customer account is created only after its
confirmation link is opened and confirmed.

### Useful commands

| Command | What it does |
|---|---|
| `npm test` | Runs the 61 automated tests: 55 security and functional tests and 6 for the online demo |
| `npm run seed-catalog` | Adds or updates the demo catalogue (categories, brands, discounts, product photos) |
| `npm run audit` | Scans dependencies for known vulnerabilities (SR-18) |
| `npm run backup` | Makes a consistent backup in `backups/` (SR-21) |
| `npm run backup -- --verify backups/<file>.db` | Restores a backup into a temporary test location and checks it (SR-21) |
| `npm run verify-audit-log` | Checks the audit log hash chain for tampering (SR-16) |
| `npm run reset-2fa -- <admin email>` | Removes an admin's two-factor authentication (lost phone and recovery codes) so they set it up again at next login; audited |

### Online demo (Vercel)

`api/index.js` and `vercel.json` let the shop run on Vercel as a public demo. Import the repository at
[vercel.com/new](https://vercel.com/new) and deploy it. No settings or environment variables are needed.

- **Try the demo** gives each visitor a separate temporary customer account. Sign-up, password reset and the staff area are
  not available online; run the project on your own computer to use them.
- The database is in temporary storage, so accounts, carts and orders are erased when Vercel restarts the app. A visitor may
  then have to press **Try the demo** again. A real shop needs a hosted database.
- The demo mode is off in the normal shop. Only `src/demo.js` turns it on.

### Windows notes
- If `npm install` fails on `better-sqlite3`, use an LTS version of Node.js. Prebuilt binaries exist
  for LTS versions, so nothing needs to be compiled.
- If port 3000 or 3443 is in use, change `HTTP_PORT` or `HTTPS_PORT` in `.env`.

---

## 2. Project structure

```
src/
  server.js              HTTPS server + HTTP→HTTPS redirect (SR-04)
  app.js                 middleware order: headers, rate limits, sessions, CSRF, routes, errors
  config.js              settings and secrets from the environment (SR-19)
  db.js                  schema, constraints, append-only audit table (SR-10, SR-16)
  payments.js            sandbox gateway client: HMAC-signed results (SR-14)
  security/
    passwords.js         bcrypt + password policy (SR-01, SR-02)
    auth.js              login check, role check, session invalidation (SR-06/07/08)
    csrf.js              anti-CSRF tokens (SR-12)
    validate.js          server-side input validation (SR-09)
    upload.js            safe image upload (SR-17)
    audit.js             hash-chained audit log (SR-16)
    alerts.js            security alerts for the admin panel, worked out from the audit log
    totp.js              two-factor authentication codes (RFC 6238), secret encryption, recovery codes
    logger.js            private error log with redaction (SR-15)
    session-store.js     server-side sessions in SQLite (SR-05)
  routes/
    shop.js              catalogue and search (public)
    auth.js              register, login, logout, reset password (SR-01/02/03/05)
    mfa.js               admins' second login step and 2FA setup (ADR-15)
    account.js           profile and change password
    orders.js            cart, checkout, payment return, order history (SR-07, SR-13, SR-14)
    gateway.js           SIMULATED third-party sandbox payment page
    admin.js             admin panel (SR-08, SR-16, SR-17)
views/                   EJS templates (auto-escaped output, SR-11)
public/                  CSS, JS and images only; no inline scripts (CSP)
scripts/                 setup, backup/restore check, audit verification
tests/                   automated tests (one or more per security requirement)
docs/                    security requirements, threat model, DREAD risk assessment, OWASP mapping,
                         architecture decisions, traceability table, incident response,
                         test report, screenshots,
                         PostgreSQL least-privilege script
```

---

## 3. Security requirements: where each one is implemented and tested

| SR | Requirement | Implementation | Automated test (`tests/security.test.js`) |
|---|---|---|---|
| SR-01 | Salted password hashes | `security/passwords.js`: bcrypt, cost 12 | *passwords are stored as salted bcrypt hashes* |
| SR-02 | Password rules + common passwords rejected | `checkPasswordPolicy()`: 10+ characters, letters and digits, block-list, must not contain email or name | *weak, short and common passwords are rejected* |
| SR-03 | Rate limiting / lockout | `routes/auth.js`: 10 attempts per IP per 15 min (HTTP 429); 5 failures lock the account for 15 min; same message for unknown email and wrong password; bcrypt always runs (timing). Sign-up gives the same answer for new and registered emails: the account is created only from an emailed confirmation link | *locks the account…*, *rate-limits…*, *no account enumeration*, *a registered and a new email get exactly the same response…* |
| SR-04 | HTTPS, redirect, HSTS | `server.js`: HTTPS only, TLS ≥ 1.2, HTTP → 301 to the configured host; HSTS via Helmet | *redirects plain HTTP to HTTPS*, *sends HSTS, CSP…* |
| SR-05 | Secure session cookies | `app.js`: `Secure`, `HttpOnly`, `SameSite=Strict`, 30-min idle expiry, renamed cookie; new session id at login and password change; logout destroys the session; password reset ends all sessions; after an idle timeout the user is told their session expired | *cookie flags*, *new session id at login*, *logout destroys the session* |
| SR-06 | Every request checked, deny by default | `app.js` mounts public routes first, then `requireLogin` for everything else; unknown paths are private | *visitors are sent to the login page* |
| SR-07 | No access to other customers' data | `orders.js`: every query uses `WHERE id = ? AND user_id = ?`; returns 404 and the attempt is audited | *cannot open another customer's order by changing the id* |
| SR-08 | Admin panel for admins only | `requireRole('admin')` on `/admin`; pages sent with `Cache-Control: no-store`; admins never see password hashes | *customer cannot open the admin panel*, *admins never see password hashes* |
| SR-09 | Server-side validation | `security/validate.js`: type, length, format and allowed values for every field; status changes follow an allow-list | *invalid input is rejected by the server* |
| SR-10 | Parameterised queries | Every query is a prepared statement with bound parameters (better-sqlite3); search escapes LIKE wildcards | *SQL injection in the login form…*, *…in search…* |
| SR-11 | Output encoding + CSP | EJS `<%= %>` escapes all output; strict CSP (`script-src 'self'`, no inline scripts, `frame-ancestors 'none'`) | *script tags… are shown as text* |
| SR-12 | Anti-CSRF tokens | `security/csrf.js`: random token per session on every form, checked on every POST, including file uploads | *form submitted without the CSRF token is rejected*, *file upload without the CSRF token…* |
| SR-13 | Prices calculated on the server | The cart stores only product id and quantity; totals come from the database; any price the client sends is ignored | *a price sent by the browser is ignored* |
| SR-14 | No card data stored; sandbox gateway | The gateway page handles card fields and discards them; the shop receives only a reference and an **HMAC-signed** status, double-checked with the gateway; failed or forged results never confirm an order | *no card number is stored or logged*, *declined payment…*, *forged "payment succeeded"…* |
| SR-15 | Generic error messages | Custom 404/500 pages show only a reference id; details go to `logs/app.log` (passwords, tokens and card numbers redacted) | *error pages show no stack traces* |
| SR-16 | Audit logging, protected from tampering | `security/audit.js`: logins, failures, lockouts, admin actions, order and payment events; SHA-256 hash chain; database triggers block UPDATE and DELETE; integrity and **security alerts** (repeated failed logins or blocked requests per IP, lockouts, forged payments, rejected uploads) shown in the admin panel. No email addresses are stored: accounts by user id, unknown emails only as a keyed fingerprint | *records security events…*, *cannot be changed or deleted*, *Audit log privacy* tests |
| SR-17 | Restricted uploads | `security/upload.js`: 2 MB limit, real type detected from the file bytes (PNG, JPEG, WebP only), random file name, stored outside `public/`, served by a validated route | *rejects a script disguised as an image*, *size limit*, *path traversal* |
| SR-18 | Pinned and scanned dependencies | Exact versions in `package.json` + `package-lock.json` (`.npmrc save-exact`); `npm run audit`; few dependencies (the session store was written in-house) | `docs/test-report.txt` includes the `npm audit` result |
| SR-19 | Secrets outside the code | `.env` (git-ignored) generated with random values by `npm run setup`; the app refuses to start without strong secrets | *refuses to start without strong secrets*, *no secrets are hard-coded* |
| SR-20 | Least-privilege database user | SQLite: database file `chmod 600`, schema changes only at setup. PostgreSQL role script: `docs/postgres-least-privilege.sql` | Manual review |
| SR-21 | Backups + tested restore | `npm run backup` (online backup); `--verify` restores into a temp location and checks integrity, row counts and the audit chain | Run `npm run backup` then `--verify` (see §4) |
| SR-22 | Change management and patching | Process in §6 below | Repository history |
| (Law 058/2021) | Account deletion | `routes/account.js`: *My account → Delete account* (password required) anonymises the user and their order addresses, cancels unpaid orders, ends every session, and appends `account_deleted` without changing the audit log. Refused for admins and while an order is paid or shipped | *Account deletion* tests |

Other measures from the plan's design phase: **fail-safe defaults** (a failed or unverifiable payment
never confirms an order; the app will not start without secrets), **least common mechanism** (the
admin area is a separate router), **economy of mechanism** (one app and one database, few
dependencies) and **defence in depth** (validation in both browser and server, CSRF tokens plus
SameSite cookies, signature check plus gateway lookup for payments).

---

## 4. Evidence for the report

1. **Automated tests:** run `npm test`. The output is the evidence: each test name refers to an SR
   number. A saved copy is in `docs/test-report.txt`.
2. **Screenshots:** example screenshots are in `docs/screenshots/`. To take your own for the
   test table in Section 6.4 of the plan:

| Plan test | How to show it in the browser |
|---|---|
| SQL injection in login and search | Log in with email `' OR '1'='1`; search for `' OR 1=1 --`. You get a normal "invalid" message or 0 results. |
| Script tags in text fields | Search for `<script>alert(1)</script>`. The text appears on the page and no pop-up opens. |
| Another customer's order | Log in as customer A, note an order URL (`/orders/1`), log in as customer B in a private window and open it. Result: "Page not found". |
| Customer visits the admin URL | As a customer, open `/admin`. Result: "Access denied". The audit log shows `access_denied`. |
| Repeated wrong passwords | Enter a wrong password 5 times. The account locks; the audit log shows `account_locked`. |
| Open the site over HTTP | Open `http://localhost:3000`. You are redirected to `https://localhost:3443`. |
| Inspect cookies | DevTools → Application → Cookies → `ssid`: HttpOnly ✓, Secure ✓, SameSite Strict. |
| Form without a CSRF token | DevTools → Elements → delete the hidden `_csrf` input of a form → submit. Result: "Request blocked" (403). |
| Modify the price in the request | DevTools → add `<input name="price" value="1">` to the add-to-cart form, or use OWASP ZAP or Burp to change the request. The order total is unchanged. |
| Upload a disallowed file type | Admin → Add product → upload a `.txt` or `.php` file renamed to `.png`. It is rejected. |
| Vulnerability scan | Run **OWASP ZAP** (Automated Scan on `https://localhost:3443`) or **Nikto** (`nikto -h https://localhost:3443 -ssl`) and save the report. |
| Restore a backup | `npm run backup`, then `npm run backup -- --verify backups/<file>.db`. Screenshot the "Restore test passed" output. |

---

## 5. Deployment hardening checklist

- [ ] `NODE_ENV=production` (HSTS max-age becomes 1 year).
- [ ] A real, trusted TLS certificate; set `TLS_KEY_PATH`, `TLS_CERT_PATH`, `PUBLIC_HOST`, and use port 443 (or a reverse proxy).
- [ ] New random `SESSION_SECRET` and `PAYMENT_SECRET` on the server (never reuse the development ones).
- [ ] Only ports 80 and 443 open in the firewall; the database file is not inside any web-served folder.
- [ ] The demo customer account is deleted; the admin password is changed after first login.
- [ ] `npm ci --omit=dev` then `npm run audit` shows no high or critical issues.
- [ ] `npm run backup` scheduled daily (e.g. cron or Task Scheduler), with copies stored off the server; restore tested.
- [ ] `logs/` monitored (failed logins, `access_denied`, `csrf_rejected`, `payment_signature_invalid`).
- [ ] The sandbox gateway is replaced with a real provider's test mode (e.g. Stripe test mode or a mobile-money sandbox) before any live payments.

## 6. Change management (SR-22)

1. Create a branch for each change.
2. Open a pull request. Another team member reviews it using the secure-coding checklist (parameterised queries, output encoding, authorisation checked on the server, prices on the server, generic errors, no secrets in code).
3. `npm test` and `npm run audit` must pass.
4. Merge. Record the change in the changelog / PR description. Deploy. Check that the site works.
5. Apply dependency and security updates at least monthly, or immediately for critical advisories, through the same steps.

## 7. Known limitations (be honest about these in the report)

- **Payment gateway is simulated** inside the app so the project works offline. It behaves like an external hosted payment page (separate page, signed result), but a real deployment must use a provider's sandbox API.
- **Two-factor authentication is for administrators only.** Customers cannot opt in yet. The setup page shows a key to type into the authenticator app (no QR code, to avoid another dependency).
- **SQLite has no database users**, so least privilege (SR-20) is enforced with file permissions. A PostgreSQL role script is provided for a production setup.
- **Emails are simulated** (written to `logs/outbox.log`).
- Rate limits are kept in memory, so they reset when the server restarts. A multi-server deployment would need a shared store (e.g. Redis).
- Visitors who open an unknown URL are sent to the login page rather than a 404 page. This is a side effect of deny-by-default routing, and it reveals nothing.
