# SecureShop: Security Requirements

| | |
|---|---|
| SDLC phase | 1. Requirements |
| Last updated | 26 November 2026 |
| Related documents | [threat-model.md](threat-model.md), [owasp-top10-mapping.md](owasp-top10-mapping.md), [architecture-decisions.md](architecture-decisions.md), [traceability.md](traceability.md) |

This document says what "secure" means for SecureShop. It is written from the code as it is today,
the [README](../README.md) and the *Application Description* PDF. Where the code and the plan
disagree, the difference is stated rather than hidden.

---

## 1. Security requirements (SR-01 to SR-22)

"Verified by" names a test in [tests/security.test.js](../tests/security.test.js) unless it says otherwise.
The latest saved test run is [test-report.txt](test-report.txt) (36 of 36 passing).

### Authentication

| ID | Requirement | How it is met | Verified by |
|---|---|---|---|
| **SR-01** | Passwords are stored only as salted, slow hashes. | bcrypt (`bcryptjs`), cost 12, random salt per password ([passwords.js](../src/security/passwords.js)). The plain password is never stored or logged. | *SR-01: passwords are stored as salted bcrypt hashes* (also checks the raw database file) |
| **SR-02** | Weak passwords are refused. | At least 10 characters, at most 72 bytes (bcrypt limit), must contain letters and digits, not on the common-password list, must not contain the email name or the person's name. A new password must differ from the current one. | *SR-02: weak, short and common passwords are rejected* |
| **SR-03** | Password guessing is limited. | 5 wrong passwords in a row lock the account for 15 minutes. One IP address gets at most 10 login attempts per 15 minutes (HTTP 429). Unknown email and wrong password give the same message, and bcrypt always runs so timing is the same. Sign-up gives the same response for new and registered emails; the account is created only from an emailed confirmation link. **Administrators** also need a 6-digit authenticator-app code (2FA); wrong codes count towards the lockout. | *locks the account after 5 failed logins*, *rate-limits repeated login attempts*, *no account enumeration*, *a registered and a new email get exactly the same response* |

### Transport and sessions

| ID | Requirement | How it is met | Verified by |
|---|---|---|---|
| **SR-04** | All traffic is encrypted. | HTTPS only, TLS 1.2 or newer ([server.js](../src/server.js)). Port 3000 only redirects (301) to the configured host, never to the request's `Host` header. HSTS is set by Helmet (1 year in production, 5 minutes in development). | *redirects plain HTTP to HTTPS*, *sends HSTS, CSP, nosniff and anti-framing headers* |
| **SR-05** | Sessions cannot be stolen or fixed. | Server-side sessions in SQLite; the cookie `ssid` is `Secure`, `HttpOnly`, `SameSite=Strict`. 30-minute idle timeout. New session id at login and at password change. Logout destroys the session. A password reset ends every session of that account. After an idle timeout the user is told "Your session expired after 30 minutes without activity". | *cookie is Secure, HttpOnly and SameSite=Strict*, *new session id is issued at login*, *logout destroys the session*, *reset link is single-use and … ends other sessions* |

### Authorisation

| ID | Requirement | How it is met | Verified by |
|---|---|---|---|
| **SR-06** | Every request is checked; deny by default. | In [app.js](../src/app.js), public routes are mounted first, then `requireLogin` guards everything after it, so any new route is private unless it is deliberately made public. | *visitors are sent to the login page for private pages* |
| **SR-07** | Customers can reach only their own data. | Every order query includes `AND user_id = ?` ([orders.js](../src/routes/orders.js)). Another customer's order returns "Page not found" and is recorded as `access_denied`. | *SR-07: a customer cannot open another customer's order* |
| **SR-08** | Only administrators reach the admin area. | `requireRole('admin')` on `/admin`. Admin pages are sent with `Cache-Control: no-store`, and no admin query selects `password_hash`. Administrators cannot use the cart or checkout. | *SR-08: a customer cannot open the admin panel*, *admins never see password hashes* |

### Input, output and business logic

| ID | Requirement | How it is met | Verified by |
|---|---|---|---|
| **SR-09** | Every input is validated on the server. | [validate.js](../src/security/validate.js) checks type, length, format and allowed values. Order status changes follow an allow-list of transitions. Request bodies are limited to 20 KB and 50 fields. | *SR-09: invalid input is rejected by the server* |
| **SR-10** | No SQL injection. | Every query is a prepared statement with bound parameters (better-sqlite3). LIKE wildcards in search are escaped. | *SQL injection in the login form…*, *SQL injection in search…* |
| **SR-11** | No cross-site scripting. | EJS `<%= %>` escapes all output (`<%-` is used only for `include()`). Strict Content Security Policy: `script-src 'self'`, no inline scripts, `frame-ancestors 'none'`. | *script tags typed into fields are shown as text* |
| **SR-12** | No cross-site request forgery. | Random per-session token on every form, compared in constant time on every POST, including file uploads ([csrf.js](../src/security/csrf.js)). `SameSite=Strict` cookie as a second layer. | *a form submitted without the CSRF token is rejected*, *a file upload without the CSRF token is rejected* |
| **SR-13** | Prices cannot be changed by the customer. | The cart holds only product ids and quantities. Prices and totals are read from the database; anything the browser sends as a price is ignored. | *a price sent by the browser is ignored* |
| **SR-14** | No card data is stored; payments cannot be faked. | Card details are typed on the (sandbox) gateway page and discarded. The shop receives a reference and an HMAC-SHA256-signed status, then also asks the gateway for the result and amount. Failed or forged results never confirm an order. | *no card number is stored or logged*, *a declined payment never confirms the order*, *a forged "payment succeeded" response is rejected* |
| **SR-17** | Uploads cannot be used to attack the server or users. | Images only (PNG, JPEG, WebP), detected from the file's first bytes. 2 MB limit, one file. Saved under a random name in `uploads/`, outside `public/`, and served only through a route that validates the name ([upload.js](../src/security/upload.js)). | *rejects a script disguised as an image*, *rejects files over the size limit*, *image route refuses path traversal* |

### Errors, logging and operations

| ID | Requirement | How it is met | Verified by |
|---|---|---|---|
| **SR-15** | Errors reveal nothing technical. | Custom 404 and 500 pages show only a short reference id. Details go to `logs/app.log` with passwords, tokens and card-like numbers redacted ([logger.js](../src/security/logger.js)). | *error pages show no stack traces or technical details* |
| **SR-16** | Security events are recorded and protected from tampering. | [audit.js](../src/security/audit.js) records 34 event types in the `audit_log` table. Each row holds a SHA-256 hash chained to the previous row. Database triggers block UPDATE and DELETE. The admin panel shows an integrity check and **security alerts** ([alerts.js](../src/security/alerts.js)): 5+ failed logins or blocked requests from one IP in 15 minutes, and any lockout, forged payment result or rejected upload in 24 hours. No email address is written to the log: accounts are identified by user id, and an email with no account only by a 16-character keyed fingerprint (HMAC-SHA256). | *records security events and the hash chain verifies*, *audit entries cannot be changed or deleted*, *Audit log privacy* tests; `npm run verify-audit-log` |
| **SR-18** | Dependencies are few, pinned and scanned. | 10 direct dependencies at exact versions (`.npmrc` `save-exact`), `package-lock.json` committed, `npm run audit`. The session store was written in-house to avoid one more package. | `npm audit` result in [test-report.txt](test-report.txt): 0 vulnerabilities |
| **SR-19** | Secrets are never in the code. | `SESSION_SECRET` and `PAYMENT_SECRET` live in `.env` (git-ignored), generated randomly by `npm run setup`. The app refuses to start if either is missing or shorter than 32 characters. | *the app refuses to start without strong secrets*, *no secrets are hard-coded in the source code* |
| **SR-20** | The application has the least database privilege it needs. | SQLite has no users, so the database file is set to `chmod 600` and the schema is only created at setup. For PostgreSQL, [postgres-least-privilege.sql](postgres-least-privilege.sql) creates a role that can only read and write rows, and can only insert into the audit log. | Manual review |
| **SR-21** | Data can be restored after loss. | `npm run backup` takes a live backup; `--verify` restores it into a temporary location and checks integrity, row counts and the audit chain ([backup.js](../scripts/backup.js)). | Manual: run backup, then `--verify` |
| **SR-22** | Changes are controlled. | Branch, review against the secure-coding checklist, `npm test` and `npm run audit` must pass, then merge and deploy ([README](../README.md) §6). | Process only. There is no CI pipeline yet, so nothing enforces it automatically. |

### Known differences from the plan

- **Multi-factor authentication** is listed as *recommended* in the plan. It is **implemented for administrators** (authenticator app, required; ADR-15). Customers cannot opt in yet.

---

## 2. Abuse cases

Each abuse case describes something an attacker wants to do, and how SecureShop stops it.

| ID | Abuse case | How SecureShop stops it | SR |
|---|---|---|---|
| AC-01 | **As an attacker, I change the price in the add-to-cart or checkout request** so I pay 1 RWF for a laptop backpack. | The cart stores only product id and quantity. Every price and total is read from the database at checkout; extra `price`, `total` or `unit_price` fields are ignored. | SR-13 |
| AC-02 | **As an attacker, I try thousands of passwords** against a customer's or the admin's account. | After 5 wrong passwords the account locks for 15 minutes, even for the correct password. Each IP address gets 10 login attempts per 15 minutes. Lockouts and rate-limit hits are audited. | SR-03, SR-16 |
| AC-03 | **As an attacker, I try emails on the login, reset and sign-up forms** to learn who has an account. | The login form always says "Invalid email or password", and bcrypt runs even for unknown emails so the timing matches. The reset form always gives the same answer. Sign-up always answers "Check your email" and runs bcrypt in both cases; only the inbox owner learns whether an account already exists. | SR-03 |
| AC-04 | **As a logged-in customer, I change `/orders/12` to `/orders/13`** to read another customer's name and address. | The query requires `user_id` to match the session. The response is "Page not found", which does not even confirm the order exists, and the attempt is recorded as `access_denied`. | SR-07, SR-16 |
| AC-05 | **As a customer, I open `/admin` or send a POST to `/admin/products/1/toggle`** to change the shop. | `requireRole('admin')` runs on the server for every `/admin` request and returns 403. The attempt is audited. | SR-06, SR-08 |
| AC-06 | **As an attacker, I type `' OR '1'='1` into the login or search box** to bypass login or dump the database. | All queries use bound parameters, so the text is data, not SQL. No database error is ever shown. | SR-10, SR-15 |
| AC-07 | **As an attacker, I put `<script>` in my name, delivery address or a search** so it runs in an admin's browser. | All output is HTML-escaped, and the CSP blocks inline scripts even if escaping were missed somewhere. | SR-11 |
| AC-08 | **As an attacker, I host a page that silently submits a form to SecureShop** while a logged-in user visits it (for example to change their name). | Every POST needs the per-session CSRF token. The `SameSite=Strict` cookie is not sent on cross-site requests anyway. | SR-12, SR-05 |
| AC-09 | **As an attacker, I edit the gateway's return URL to `status=succeeded`** so an unpaid order becomes paid. | The status is HMAC-signed with a secret the browser never sees. The shop also asks the gateway directly and checks the amount. A bad signature leaves the order unchanged and is audited as `payment_signature_invalid`. | SR-14 |
| AC-10 | **As an attacker, I replay a genuine "succeeded" return URL** to mark a second order as paid. | The signature covers the reference and amount, each payment attempt has a new random reference, and the order must still be `pending_payment` and belong to the logged-in user. | SR-14 |
| AC-11 | **As a malicious or compromised admin, I upload `shell.php` renamed to `shell.png`** to run code on the server. | The real file type is read from the first bytes, so only PNG, JPEG or WebP pass. The file gets a random name, sits outside `public/`, is never executed and is served with a fixed image content type and `nosniff`. | SR-17 |
| AC-12 | **As an attacker, I request `/images/..%2F..%2F.env`** to download secrets. | The image route accepts only names matching `^[a-f0-9]{32}\.(png\|jpg\|webp)$`; anything else returns 404. | SR-17 |
| AC-13 | **As an attacker, I steal a session cookie through XSS or a network sniffer.** | `HttpOnly` stops JavaScript reading it, `Secure` and HSTS keep it off plain HTTP, the session expires after 30 idle minutes, and logout or a password change ends it on the server. | SR-04, SR-05 |
| AC-14 | **As an attacker, I set a known session id in the victim's browser** before they log in (session fixation). | A new session id is issued at login. | SR-05 |
| AC-15 | **As an attacker, I send a huge request or flood the site** to make it unavailable. | Bodies are limited to 20 KB and 50 fields; uploads to 2 MB. There is a global limit of 600 requests per IP per 15 minutes. | SR-09 |
| AC-16 | **As an attacker, I trigger an error** to read stack traces, file paths or SQL. | Users see only a generic message and a reference id; details go to the private log. | SR-15 |
| AC-17 | **As an insider with database access, I delete audit rows** to hide what I did. | Triggers block UPDATE and DELETE, and the hash chain shows any change. See the residual risk in [threat-model.md](threat-model.md): someone who can rewrite the whole database file could rebuild the chain. | SR-16 |
| AC-18 | **As an attacker, I intercept a password-reset link** or guess one. | Tokens are 32 random bytes, stored only as a SHA-256 hash, single use, valid 30 minutes, and every outstanding link is cancelled when one is used. | SR-05, SR-19 |
| AC-19 | **As an admin, I move a delivered order back to "pending"** or skip "shipped". | Status changes follow a fixed allow-list; anything else is refused. The update also checks the old status, so two admins acting at once cannot conflict. | SR-09 |
| AC-20 | **As an attacker with a customer's open session, I delete their account.** | Deletion requires the current password, a CSRF token, and is refused while an order is paid or shipped. Every attempt is audited. | SR-05, SR-12, SR-16 |
| AC-21 | **As an attacker, I sign up with someone else's email** to take over the account they create later. | The account is created only when the link sent to that inbox is confirmed. If the real owner confirms by mistake, a password reset removes the attacker's access (residual risk, see the threat model). | SR-03 |

---

## 3. Data classification

Classification levels used here:

- **Restricted:** whoever has it can act as a user or as the shop. Must never leave the server, never be logged, never be shown.
- **Confidential:** personal data or business data. Only the owner and administrators see it, always over HTTPS.
- **Internal:** not personal, but not meant for the public.
- **Public:** meant to be seen by anyone.

| Data | Where it is kept | Class | How it is protected |
|---|---|---|---|
| Passwords (plain) | Nowhere. Only in memory during a request. | Restricted | HTTPS in transit; never stored; redacted from logs; password fields are never refilled on forms |
| Password hashes | `users.password_hash` | Restricted | bcrypt cost 12; never selected by admin queries; database file `chmod 600` |
| Card number, expiry, CVC | Nowhere. Only in memory during the sandbox gateway request. | Restricted | Never stored or logged (tested); redacted by the logger; only test cards are accepted |
| Session id | Cookie `ssid`; `app_sessions` table | Restricted | `Secure`, `HttpOnly`, `SameSite=Strict`; random; 30-minute idle expiry; destroyed at logout |
| Password-reset tokens | Hash in `password_resets`; the plain link in `logs/outbox.log` (development only) | Restricted | Only a SHA-256 hash in the database; single use; 30 minutes. **The development outbox file holds live links**, so treat `logs/` as Restricted. |
| `SESSION_SECRET`, `PAYMENT_SECRET` | `.env` | Restricted | Git-ignored; generated randomly; file mode 600; the app refuses weak values |
| TLS private key | `certs/key.pem` | Restricted | Git-ignored; file mode 600 |
| Email address | `users.email`; `pending_registrations.email` until confirmed (30 minutes); `logs/outbox.log` (development). Audit entries written before 26 November 2026 may also contain emails. | Confidential (personal data) | Visible only to the owner and admins; HTTPS; not shown in error messages; never written to the audit log; replaced by `deleted-<id>@invalid` when the account is deleted |
| Full name | `users.name`, `orders.shipping_name` | Confidential (personal data) | Owner and admins only |
| Delivery address | `orders.shipping_address` | Confidential (personal data) | Owner (ownership check on every query) and admins only |
| Order history (items, totals, status, dates) | `orders`, `order_items` | Confidential (personal data) | Ownership check; admins only otherwise |
| Payment reference | `orders.payment_ref`, `gateway_sessions` | Confidential | Random 96-bit value; bound to the user when the result is processed |
| IP addresses | `audit_log.ip` | Confidential (personal data) | Admins only; audit log is append-only |
| Audit log | `audit_log` table | Confidential | Append-only (triggers); hash chain; admins only |
| Application error log | `logs/app.log` | Internal | Sensitive fields redacted; folder not served; file mode 600 |
| Product data, prices, stock, images | `products`, `uploads/` | Public | Changed only by admins; every change audited |

---

## 4. Compliance note

> This section is a project-level summary, not legal advice.

### 4.1 Rwanda: Law No. 058/2021 of 13/10/2021 relating to the protection of personal data and privacy

**Does it apply?** In the current form, as a student demonstration with demo accounts, SecureShop
processes little or no real personal data. If it were run for real customers in Rwanda, it would
process personal data (names, emails, delivery addresses, IP addresses, order history), and the
operator would be a *data controller* under the law.

**What SecureShop already does that supports the law:**

| Principle | How SecureShop supports it |
|---|---|
| Data minimisation | Only name, email, password hash, delivery address and orders are collected. No phone number, date of birth, national ID or card data. |
| Security of processing | HTTPS, bcrypt, access control, ownership checks, CSRF and XSS protection, encrypted transport, least privilege, backups (SR-01 to SR-21). |
| Accountability | Tamper-evident audit log of security events (SR-16). |
| Breach detection | Audit events such as `account_locked`, `access_denied` and `payment_signature_invalid`, and the audit chain check, can reveal an incident. See [incident-response.md](incident-response.md). |
| Purpose limitation | Data is used only to run accounts and orders. |

**Gaps for a real deployment.** These are not implemented, and are listed here instead of being assumed:

1. **Registration.** The operator must register with the NCSA (National Cyber Security Authority, the supervisory authority) **before** processing personal data. This is an organisational step, not a code change.
2. **Breach notification (Article 43).** A personal data breach must be notified to the NCSA **within 48 hours** of becoming aware of it, followed by a **detailed report within 72 hours**, and affected people must be informed. The steps are in [incident-response.md](incident-response.md#4-notification).
3. **Data subject rights.** Customers can see their orders, change their name, and **delete their account** (*My account → Delete account*): name, email and delivery addresses are anonymised, unpaid orders are cancelled and every session is ended. There is still no feature to **download** one's data; that would have to be done by hand.
4. **Erasure and the audit log.** Deletion leaves the audit log untouched so the hash chain stays valid, and since 26 November 2026 the log stores no email addresses, so a deleted user can no longer be identified from new entries. Two things remain: **IP addresses** of a deleted user stay in the log, and **entries written before this change** may still contain emails (they cannot be changed without breaking the chain). Keeping these needs a documented retention period and legal basis for security logs. Backups and `logs/outbox.log` also keep old data until they are rotated.
5. **Retention periods.** None are defined for accounts, orders, logs or backups. Expired sessions are purged every 15 minutes and expired unconfirmed sign-ups on the next sign-up; nothing else is purged.
6. **Storage location (Article 50).** Personal data must be stored in Rwanda. Storage outside Rwanda needs authorisation from the NCSA. The server, the database and **the backups** for a real deployment must therefore be hosted in Rwanda unless that authorisation is obtained.
7. **Privacy notice.** There is no privacy notice or consent text on the registration page.

### 4.2 PCI DSS (Payment Card Industry Data Security Standard)

**Current position: PCI DSS does not apply to SecureShop as it stands.** PCI DSS applies to systems
that store, process or transmit real cardholder data. SecureShop works only in **sandbox mode**:

- The gateway accepts only fixed test card numbers (`4242 4242 4242 4242`, `4000 0000 0000 0002`).
- No card number, expiry or CVC is stored in the database or written to any log. This is checked by an automated test that scans the database file and logs.
- There are no card-related columns in any table.

**An honest caveat about the demo.** The "external" gateway is simulated **inside the same Node.js
process** so the project works offline. That means the card fields are posted to the shop's own
server (`POST /sandbox-gateway/pay/:ref`) and pass through its memory, even though they are discarded.
With test cards this is harmless. **With real cards, this design would put the shop's server fully in
PCI DSS scope**, so it must not be used for real payments.

**For a real deployment:**

- Replace the simulated gateway with a provider's hosted payment page or redirect, for example Stripe Checkout or a mobile-money provider, so card data goes straight from the browser to the provider and never touches SecureShop's server.
- With a fully outsourced, redirect-style integration, merchants are usually eligible for the shortest self-assessment, **SAQ A**. Which questionnaire applies depends on the exact integration and must be confirmed with the payment provider or acquirer. I have not assumed it here.
- The current PCI DSS version should be checked when this is done (v4.0.1 is the latest I know of).
- The existing controls (HMAC-signed results, server-side confirmation, no card storage, TLS 1.2+, audit logging) carry over to a real provider.

---

## 5. Open questions

| # | Question | Why it matters |
|---|---|---|
| 1 | How long should accounts, orders, audit entries and backups be kept? | Needed for Law 058/2021 compliance and for erasure requests. |
| 2 | The SR numbers come from the project plan (Section 5.2), which is not in this repository. | The titles here are taken from the README and the PDF; check them against the plan. |
