# SecureShop: Security Architecture Decisions

| | |
|---|---|
| SDLC phase | 2. Design |
| Format | Lightweight architecture decision records (ADRs) |
| Last updated | 26 November 2026 |
| Related documents | [threat-model.md](threat-model.md), [security-requirements.md](security-requirements.md) |

Each record states the problem, what was decided, and what that costs. All decisions are
**Accepted** and implemented unless the status says otherwise. They were written down after the
code was built, based on what the code does and on the README and PDF.

| ADR | Decision | Status |
|---|---|---|
| [ADR-01](#adr-01-https-only-with-a-redirect-only-http-listener) | HTTPS only, with a redirect-only HTTP listener | Accepted |
| [ADR-02](#adr-02-server-side-sessions-stored-in-sqlite) | Server-side sessions stored in SQLite | Accepted |
| [ADR-03](#adr-03-role-based-access-control-deny-by-default) | Role-based access control, deny by default | Accepted |
| [ADR-04](#adr-04-least-privilege-database-access) | Least-privilege database access | Accepted (partly, see notes) |
| [ADR-05](#adr-05-sqlite-with-prepared-statements-only) | SQLite with prepared statements only | Accepted |
| [ADR-06](#adr-06-server-rendered-pages-with-a-strict-content-security-policy) | Server-rendered pages with a strict Content Security Policy | Accepted |
| [ADR-07](#adr-07-bcrypt-for-password-storage) | bcrypt for password storage | Accepted |
| [ADR-08](#adr-08-synchronizer-csrf-tokens-plus-samesitestrict-cookies) | Synchronizer CSRF tokens plus `SameSite=Strict` cookies | Accepted |
| [ADR-09](#adr-09-hosted-payment-page-with-signed-results) | Hosted payment page with signed results | Accepted (simulated) |
| [ADR-10](#adr-10-tamper-evident-audit-log-in-the-database) | Tamper-evident audit log in the database | Accepted |
| [ADR-11](#adr-11-uploads-validated-by-content-and-stored-outside-the-web-root) | Uploads validated by content and stored outside the web root | Accepted |
| [ADR-12](#adr-12-secrets-from-the-environment-fail-to-start-if-weak) | Secrets from the environment; fail to start if weak | Accepted |
| [ADR-13](#adr-13-few-exactly-pinned-dependencies) | Few, exactly pinned dependencies | Accepted |
| [ADR-14](#adr-14-generic-errors-with-a-reference-id) | Generic errors with a reference id | Accepted |
| [ADR-15](#adr-15-multi-factor-authentication-for-administrators) | Multi-factor authentication for administrators | Accepted (27 November 2026) |

---

### ADR-01: HTTPS only, with a redirect-only HTTP listener

**Context.** Passwords, session cookies and personal data cross the internet. Plain HTTP exposes
them to anyone on the network.

**Decision.** The app is served only by a Node `https` server with `minVersion: 'TLSv1.2'`
([server.js](../src/server.js)). A second plain-HTTP listener on port 3000 does nothing except
return `301` to the same path on HTTPS. The redirect target is built from `PUBLIC_HOST` in the
configuration, never from the request's `Host` header. Helmet sends HSTS; the CSP includes
`upgrade-insecure-requests`. The session cookie is `Secure`.

**Consequences.**
- ➕ No page, cookie or form is ever sent unencrypted.
- ➕ Forged `Host` headers cannot turn the redirect into an open redirect.
- ➖ Development uses a self-signed certificate (`npm run setup`), so browsers show a warning.
- ➖ HSTS is only 5 minutes in development so a laptop is not locked to HTTPS on `localhost` for a year; production must set `NODE_ENV=production` to get 1 year.
- ➖ If a TLS-terminating reverse proxy is added later, `trust proxy` and the redirect logic must be revisited.

### ADR-02: Server-side sessions stored in SQLite

**Context.** The shop needs to remember who is logged in, the cart and the CSRF token. Storing
these in a signed client cookie or JWT would let users see the data, would make logout unable to
cancel a stolen token, and would make carts tamperable if signing were ever misconfigured.

**Decision.** Use `express-session` with an in-house SQLite store
([session-store.js](../src/security/session-store.js)). Only a random session id travels in the
cookie `ssid` (`HttpOnly`, `Secure`, `SameSite=Strict`). Idle timeout of 30 minutes, rolling.
Regenerate the id at login and password change; destroy it at logout. Expired rows are purged every
15 minutes. `loadUser` re-checks the user on every request and ends the session if the account was
deleted, its role changed or its password changed.

**Consequences.**
- ➕ Logout, password reset and role changes take effect immediately, on every device.
- ➕ The cart cannot be edited by the client; prices are never in the session.
- ➖ Every anonymous visitor gets a session row (`saveUninitialized: true`), needed for the cart and CSRF token. The global rate limit and purge job keep this in check.
- ➖ A multi-server deployment would need a shared session store.

### ADR-03: Role-based access control, deny by default

**Context.** There are three kinds of user (visitor, customer, administrator). Forgetting a check
on one new route is the most common way access control breaks.

**Decision.** Two roles in the database, enforced by a `CHECK` constraint (`customer`, `admin`).
In [app.js](../src/app.js) routes are mounted in a fixed order: public routes first, then
`/admin` behind `requireRole('admin')`, then `requireLogin` for **everything else**, then
`requireRole('customer')` for shopping routes. New routes are private by default. Ownership
(`user_id = ?`) is enforced inside the SQL queries, not only in route code. Accounts created through
Sign up are always customers; admins are created only by the setup script.

**Consequences.**
- ➕ A route someone forgets to protect is still private.
- ➕ IDOR is prevented in the query itself, so a missing `if` cannot leak data.
- ➖ Visitors who open an unknown URL are sent to login instead of a 404, because unknown paths are treated as private. This reveals nothing but can be confusing.
- ➖ Only two roles; there is no finer-grained permission model (for example "can edit products but not orders").

### ADR-04: Least-privilege database access

**Context.** If the application is compromised, the database account it uses decides how much
damage is possible.

**Decision.**
- **SQLite (used now).** SQLite has no database users, so the database file is set to mode `600` (owner read and write only), it lives outside any served folder, and the schema is created only by `openDatabase` at start-up and by the setup script.
- **PostgreSQL (for production).** [postgres-least-privilege.sql](postgres-least-privilege.sql) creates a `secureshop_app` role with only `SELECT`, `INSERT`, `UPDATE` on data tables, `DELETE` only on sessions, and only `SELECT`, `INSERT` on the audit log. No `CREATE`, `DROP`, `ALTER` or `TRUNCATE`.

**Consequences.**
- ➕ On PostgreSQL, even a compromised app cannot drop tables or rewrite the audit log.
- ➖ On SQLite, the app process can still do anything to the file, including dropping the audit triggers (threat T-47). File permissions protect against *other* users, not against the app itself.
- ➖ On Windows, `chmod 600` has limited effect; NTFS permissions would need to be set by hand.
- ➖ The PostgreSQL script is provided but has not been tested against a running PostgreSQL in this project. **I have not verified that the app runs unchanged on PostgreSQL**; the code uses `better-sqlite3` directly, so a port would need a different driver.

### ADR-05: SQLite with prepared statements only

**Context.** SQL injection is one of the most damaging web flaws. The shop is small, runs on one
machine and should be easy to install.

**Decision.** Use SQLite through `better-sqlite3`. Every query is prepared once with `?` or
`@name` placeholders and run with bound values. SQL is never built by joining strings with user
input; the only template string in queries is a fixed table name in the backup script. Use
`foreign_keys = ON`, `trusted_schema = OFF`, and `CHECK` constraints for prices, stock, roles and
statuses.

**Consequences.**
- ➕ Injection is prevented by construction, and the database rejects impossible values even if validation is missed.
- ➕ No separate database server to install or secure.
- ➖ Single writer, single server. Fine for this project, not for high traffic.

### ADR-06: Server-rendered pages with a strict Content Security Policy

**Context.** XSS lets an attacker act as the victim. Single-page apps with large JavaScript
frameworks increase the attack surface.

**Decision.** Pages are rendered on the server with EJS, which escapes everything in `<%= %>`.
`<%-` (unescaped) is used only for `include()`. A strict CSP allows scripts, styles, fonts and
connections only from the site itself, no inline scripts, `object-src 'none'`,
`frame-ancestors 'none'`, `form-action 'self'`, `base-uri 'self'`. The small amount of client
JavaScript is in [public/js/app.js](../public/js/app.js).

**Consequences.**
- ➕ Two independent layers against XSS: escaping, and a CSP that blocks injected scripts.
- ➕ No front-end build chain or framework dependencies.
- ➖ Any future inline `<script>` or `onclick=` will silently fail; developers must put code in `public/js/`.

### ADR-07: bcrypt for password storage

**Context.** If the database leaks, password hashes must be slow to crack.

**Decision.** bcrypt with cost 12 (configurable via `BCRYPT_ROUNDS`), using `bcryptjs`, a
pure-JavaScript implementation. Passwords are limited to 72 bytes because bcrypt ignores anything
longer. When the email is unknown, a dummy hash is still checked so the response time is the same.

**Consequences.**
- ➕ Salted and deliberately slow; widely reviewed.
- ➕ Pure JavaScript, so nothing native to compile on Windows.
- ➖ The pure-JavaScript version is slower than native bcrypt, and runs on the main thread while hashing. Acceptable at this scale, combined with login rate limits.
- ➖ Argon2id is the more modern choice; bcrypt was chosen for simplicity and compatibility.

### ADR-08: Synchronizer CSRF tokens plus `SameSite=Strict` cookies

**Context.** A logged-in user visiting a malicious site could be made to submit a form to
SecureShop.

**Decision.** A random 32-byte token per session is placed in every form and checked on every
POST, PUT, PATCH and DELETE with a constant-time comparison ([csrf.js](../src/security/csrf.js)).
Multipart uploads are checked straight after Multer parses them and before anything is saved. The
session cookie is `SameSite=Strict` as a second layer. Logout is a POST form, not a link.

**Consequences.**
- ➕ Either layer alone would stop CSRF; together they also cover older browsers.
- ➖ `SameSite=Strict` means a user following a link to SecureShop from another site (for example an email) arrives logged out on that first request.

### ADR-09: Hosted payment page with signed results

**Context.** Handling card numbers brings a system into PCI DSS scope. The project must also work
offline for demonstration.

**Decision.** Use the hosted-payment-page pattern: the shop creates a payment reference and
redirects the customer to the gateway's page; card details are entered only there. The gateway
redirects back with `ref`, `status` and an HMAC-SHA256 signature using `PAYMENT_SECRET`. The shop
verifies the signature, checks the order belongs to the user and is still pending, and **also**
asks the gateway for the status and amount before marking the order paid. Stock is taken and the
order marked paid in one transaction. For the demo, the gateway is **simulated inside the same
app** ([routes/gateway.js](../src/routes/gateway.js), [payments.js](../src/payments.js)).

**Consequences.**
- ➕ No card data is stored or logged; forged or replayed results fail.
- ➕ Fail-safe: any doubt leaves the order unpaid.
- ➖ Because the simulation is in-process, card fields are posted to SecureShop's own server. That is harmless with test cards, but **must be replaced by a real provider before real payments**, or the server falls into PCI DSS scope.
- ➖ If stock runs out between payment and confirmation, the customer has paid but the order fails; a real integration needs an automatic refund.

### ADR-10: Tamper-evident audit log in the database

**Context.** Security events must be recorded so incidents can be investigated and users cannot
deny their actions. Plain log files are easy to edit.

**Decision.** Record security events in an `audit_log` table ([audit.js](../src/security/audit.js)).
Each row stores the SHA-256 of its own content plus the previous row's hash. Triggers abort any
UPDATE or DELETE. `verify()` walks the chain; the admin page and `npm run verify-audit-log` show the
result. Technical errors go to a separate file, `logs/app.log`.

**Consequences.**
- ➕ Partial edits or deletions are detected.
- ➕ Events can be queried by user, type and time.
- ➖ The log lives in the same database as the data. Someone with write access to the file can drop the triggers and rebuild the whole chain (T-47). Copying the latest hash off the server would close this.
- ➖ The SDLC checklist asks for audit logging "to `logs/`". This design stores the audit log in the database instead; only errors go to `logs/`. **This difference should be either accepted in the checklist or resolved by adding an export.**
- ➖ Append-only storage of emails and IP addresses conflicts with erasure requests under data-protection law; a retention policy is needed.

### ADR-11: Uploads validated by content and stored outside the web root

**Context.** Admins upload product images. File uploads are a classic route to remote code
execution and stored XSS.

**Decision.** Multer with memory storage, 2 MB limit, one file ([upload.js](../src/security/upload.js)).
The type is detected from the first bytes (PNG, JPEG, WebP); the filename and browser MIME type
are ignored. Files are saved as `<32 random hex>.<detected type>` in `uploads/`, which is not inside
`public/`. They are served by `/images/:name`, which accepts only names matching that exact pattern.
Helmet's `nosniff` stops the browser guessing a different type.

**Consequences.**
- ➕ Web shells, HTML and SVG cannot be uploaded or executed.
- ➖ Images are not re-encoded, so metadata (for example GPS data in a JPEG) is kept. Re-encoding would remove it but needs an image library.

### ADR-12: Secrets from the environment; fail to start if weak

**Context.** Secrets in source code end up in version control and in every copy of the project.

**Decision.** `SESSION_SECRET` and `PAYMENT_SECRET` come only from environment variables or `.env`
([config.js](../src/config.js)). `npm run setup` generates them with 48 random bytes and writes
`.env` with mode 600. `.env` and `certs/` are in `.gitignore`. The app refuses to start if either
secret is missing or shorter than 32 characters. Admin and demo passwords are random and shown once.

**Consequences.**
- ➕ No secrets in the repository; no default passwords.
- ➖ The secrets are still plain text on disk. A production server could use an OS secret store or the hosting platform's secret manager.
- ➖ Rotating `SESSION_SECRET` logs everyone out (useful during an incident). Rotating `PAYMENT_SECRET` invalidates in-flight payment returns.

### ADR-13: Few, exactly pinned dependencies

**Context.** Every dependency is code you did not write and must trust.

**Decision.** 10 direct dependencies, each at an exact version (`.npmrc` `save-exact`), with
`package-lock.json` pinning everything below them. The session store was written in-house instead
of adding a package. `npm run audit` checks production dependencies.

**Consequences.**
- ➕ Small attack surface; installs are reproducible from the lock file.
- ➖ Exact pins do not update themselves; without Dependabot or a scheduled audit, fixes must be applied by hand.
- ➖ The in-house session store is project code that must be maintained and reviewed.

### ADR-14: Generic errors with a reference id

**Context.** Stack traces and SQL errors help attackers.

**Decision.** A final error handler in [app.js](../src/app.js) shows "Something went wrong" with a
short random reference id. Details go to `logs/app.log`, keyed by the same id, with sensitive
fields redacted. If the error page itself fails to render, a plain-text message is sent instead of
Express's default handler.

**Consequences.**
- ➕ Users and attackers learn nothing; support can still find the exact error from the reference.
- ➖ Developers must read `logs/app.log` to debug.

### ADR-15: Multi-factor authentication for administrators

**Status: Accepted, implemented 27 November 2026.**

**Context.** A stolen admin password gave full control of products, prices and orders (threat T-08).

**Decision.** Administrators must enter a 6-digit code from an authenticator app (TOTP, RFC 6238)
after their password ([totp.js](../src/security/totp.js), [routes/mfa.js](../src/routes/mfa.js)).
- **Written in-house with Node's `crypto`**, no new dependency (ADR-13). Checked against the RFC 6238 test vectors.
- **Login state.** A correct password only stores `mfaPending` in a new session; `req.session.user` is set, with another new session id, after the code is verified. `loadUser` ends any admin session without the `mfa` flag, which also logged out admins whose sessions predated 2FA.
- **Enrolment.** An admin with no 2FA is sent to a setup page (key for manual entry plus an `otpauth://` link), must enter a valid code, and is then shown 10 one-time recovery codes once (`Cache-Control: no-store`).
- **Storage.** The secret is encrypted with AES-256-GCM using a key derived from `SESSION_SECRET` (HKDF). Recovery codes are stored as SHA-256 hashes. The last accepted time step is stored so a code cannot be reused.
- **Brute force.** Wrong codes count towards the account lockout (5 failures), a pending login ends after 5 wrong codes or 5 minutes, and the code step has its own per-IP rate limit.
- **No takeover through enrolment.** Existing 2FA cannot be replaced from the website. Lost phone: use a recovery code; lost codes too: `npm run reset-2fa -- <email>` on the server.
- **Monitoring.** `mfa_failed` (critical: the password was right), `mfa_enrolled`, `mfa_recovery_code_used` and `mfa_reset_by_script` raise admin alerts.

**Consequences.**
- ➕ A stolen admin password alone no longer gives access.
- ➖ **First enrolment trusts the password.** An attacker who steals the password of an admin who has *never* set up 2FA could enrol first. Mitigation: the admin sets up 2FA right after `npm run setup`, and `mfa_enrolled` raises an alert.
- ➖ Rotating `SESSION_SECRET` makes stored secrets unreadable, so every admin must use a recovery code and then be reset with `npm run reset-2fa`.
- ➖ No QR code is drawn (that would need a library); the key is typed or the `otpauth://` link is used.
- ➖ Customers cannot opt in to 2FA yet, and admins cannot regenerate recovery codes from the website.
