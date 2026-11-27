# SecureShop: Traceability Table

| | |
|---|---|
| Purpose | Link every security requirement through all SDLC phases: requirement → threat → control → test → evidence |
| Last updated | 27 November 2026 |
| Sources | [security-requirements.md](security-requirements.md) (requirements), [threat-model.md](threat-model.md) (threat ids T-xx), [tests/security.test.js](../tests/security.test.js) (tests), [test-report.txt](test-report.txt) (latest run: 52 of 52 passing) |

**How to read it.** *Threat* gives the STRIDE letter and the threat id from the threat model.
*Test* is the name of an automated test unless it says "Manual". *Evidence* is what to show a
reviewer: the test report always applies; screenshots are listed where they exist.

> **About the screenshots.** I matched the existing files in `docs/screenshots/` to rows by their
> file names only. Check that each one shows what the row claims. Screenshots marked **(to take)**
> do not exist yet; the steps to take them are in the [README](../README.md#4-evidence-for-the-report).

---

## 1. Authentication

| Requirement | Threat (STRIDE) | Control | Test | Evidence |
|---|---|---|---|---|
| **SR-01** Passwords stored only as salted bcrypt hashes | I: database leak exposes passwords | bcrypt cost 12 ([passwords.js](../src/security/passwords.js)) | *SR-01: passwords are stored as salted bcrypt hashes, never in plain text* | Test report |
| **SR-02** Weak passwords refused | S: password guessing (T-06) | Policy: 10+ chars, letters and digits, block-list, not the email or name | *SR-02: weak, short and common passwords are rejected* | Test report |
| **SR-03** Accounts lock after 5 failed logins | S: password guessing (T-06) | Lockout in `POST /login` ([routes/auth.js](../src/routes/auth.js)) | *locks the account after 5 failed logins, even with the right password afterwards* (6th attempt blocked) | Test report; `03-login-failed.png` |
| **SR-03** 10 login attempts per IP per 15 minutes | S: credential stuffing (T-07) | `express-rate-limit` on `/login` | *rate-limits repeated login attempts from one IP address (HTTP 429)* | Test report |
| **SR-03** Login and reset do not reveal accounts | I: account enumeration (T-09) | Same message; dummy bcrypt for unknown emails; same reset answer | *gives the same message for an unknown email and a wrong password*; *unknown email gets the same reset response* | Test report |
| **SR-03** Sign-up does not reveal accounts | I: account enumeration (T-09), S: pre-hijacking (T-09a) | Account created only from an emailed confirmation link; same response and bcrypt work in both cases | *a registered and a new email get exactly the same response…*; *the account is created only when the emailed link is confirmed…* | Test report; **(to take)** "Check your email" page for a new and a registered email |
| Administrators log in with two-factor authentication (ADR-15) | S: stolen admin password (T-08) | Authenticator-app code after the password; secret encrypted; codes single-use; recovery codes hashed; wrong codes count towards lockout ([totp.js](../src/security/totp.js), [routes/mfa.js](../src/routes/mfa.js)) | *TOTP codes match the RFC 6238 test vectors*; *a correct admin password alone does not open the admin area*; *a wrong code is refused…; a used code cannot be replayed*; *a new admin must set up 2FA first…*; *wrong codes count towards the account lockout* | Test report; **(to take)** setup page (blur the key), recovery-codes page (blur the codes), code prompt, wrong-code error |
| Password reset links are single-use and expire in 30 minutes | S: reset link reuse (T-10) | 256-bit token stored as SHA-256; `used` flag; 30-minute expiry | *reset link is single-use and changing the password ends other sessions* | Test report |

## 2. Transport and sessions

| Requirement | Threat (STRIDE) | Control | Test | Evidence |
|---|---|---|---|---|
| **SR-04** HTTPS only | S, T, I: interception (T-01, T-02, T-03) | HTTPS server, TLS 1.2+; HTTP listener only redirects ([server.js](../src/server.js)) | *redirects plain HTTP to HTTPS* | Test report |
| **SR-04** Security headers | I: clickjacking (T-22); E: XSS (T-20) | Helmet: HSTS, CSP, `X-Frame-Options`, `nosniff` ([app.js](../src/app.js)) | *sends HSTS, CSP, nosniff and anti-framing headers* | Test report |
| **SR-05** Secure session cookie | S: session hijacking (T-15) | `ssid`: `Secure`, `HttpOnly`, `SameSite=Strict`, 30-minute idle expiry | *session cookie is Secure, HttpOnly and SameSite=Strict, with an expiry* | Test report; **(to take)** DevTools cookie view |
| **SR-05** New session id at login | S: session fixation (T-14) | `req.session.regenerate()` | *a new session id is issued at login* | Test report |
| **SR-05** Logout ends the session | S: stolen cookie reused (T-15) | Session destroyed on the server | *logout destroys the session* | Test report |
| **SR-05** Users are told when their session timed out | S: user unaware of logout on a shared computer | Hint cookie `ss_active` set at login, cleared at logout ([security/auth.js](../src/security/auth.js)) | *after the idle timeout the user is told their session expired, once*; *a normal logout does not say the session expired* | Test report; **(to take)** login page with the expired message |

## 3. Authorisation

| Requirement | Threat (STRIDE) | Control | Test | Evidence |
|---|---|---|---|---|
| **SR-06** Private pages need login | E: unauthenticated access | Deny-by-default route order ([app.js](../src/app.js)) | *visitors are sent to the login page for private pages* | Test report |
| **SR-07** Users see only their own orders | I: IDOR (T-24) | `WHERE id = ? AND user_id = ?` on every order query ([routes/orders.js](../src/routes/orders.js)) | *SR-07: a customer cannot open another customer's order by changing the id in the URL* (returns 404) | Test report; **(to take)** "Page not found" for another customer's order |
| **SR-08** Only admins manage products | E: elevation of privilege (T-33) | `requireRole('admin')` on `/admin` | *SR-08: a customer cannot open the admin panel* (403, including a POST) | Test report; `09-customer-admin-denied.png` |
| **SR-08** Admins never see password hashes | I: hash disclosure (T-39) | No admin query selects `password_hash` | *admins never see password hashes* | Test report |

## 4. Input, output and business logic

| Requirement | Threat (STRIDE) | Control | Test | Evidence |
|---|---|---|---|---|
| **SR-09** Server-side validation | T: invalid input (T-25) | [validate.js](../src/security/validate.js); status allow-list | *SR-09: invalid input is rejected by the server* | Test report |
| **SR-10** No SQL injection | T, I: SQL injection (T-19, T-41) | Prepared statements only ([db.js](../src/db.js)) | *SQL injection in the login form…*; *SQL injection in search is treated as plain text* | Test report |
| **SR-11** No XSS | E: XSS (T-20, T-40) | EJS escaping; strict CSP | *script tags typed into fields are shown as text, not executed* | Test report; `08-xss-search.png` |
| **SR-12** No CSRF | T: forged requests (T-17) | Synchronizer token ([csrf.js](../src/security/csrf.js)); `SameSite=Strict` | *a form submitted without the CSRF token is rejected*; *a file upload without the CSRF token is rejected* | Test report; **(to take)** "Request blocked" page |
| **SR-13** Prices cannot be changed by users | T: edited cart request (T-23) | Totals calculated from database prices ([routes/orders.js](../src/routes/orders.js)) | *a price sent by the browser is ignored*; **Manual** with OWASP ZAP | Test report; **(to take)** ZAP request/response screenshot |
| **SR-14** No card data stored; payments cannot be faked | S, T: forged or replayed payment result (T-28, T-29); I: card data (T-30) | HMAC-SHA256 signature + gateway lookup ([payments.js](../src/payments.js)) | *no card number is stored or logged*; *a declined payment never confirms the order*; *a forged "payment succeeded" response is rejected* | Test report; `06-gateway.png`, `07-order-paid.png` |
| **SR-17** Safe uploads | E: web shell (T-34); D: huge file (T-35); I: path traversal (T-21) | Magic-byte check, 2 MB, random name, outside `public/` ([upload.js](../src/security/upload.js)) | *rejects a script disguised as an image…*; *rejects files over the size limit*; *image route refuses path traversal* | Test report; **(to take)** rejected `.php` renamed to `.png` |

## 5. Errors, logging and monitoring

| Requirement | Threat (STRIDE) | Control | Test | Evidence |
|---|---|---|---|---|
| **SR-15** Generic error pages | I: stack traces (T-51) | Final error handler with reference id ([app.js](../src/app.js)); redacting logger | *error pages show no stack traces or technical details* | Test report |
| **SR-16** Security events are recorded | R: repudiation (T-32, T-37) | Audit log, 34 event types ([audit.js](../src/security/audit.js)) | *records security events and the hash chain verifies* | Test report; `15-admin-audit.png`; sample rows from **Admin → Audit log** |
| **SR-16** Audit log cannot be changed | R, T: log tampering (T-46) | Append-only triggers + SHA-256 hash chain | *audit entries cannot be changed or deleted*; `npm run verify-audit-log` | Test report; **(to take)** "Integrity check passed" |
| Audit log stores no email addresses | I: personal data in logs (T-48) | User id for accounts; keyed fingerprint for unknown emails | *a failed login for an unknown email stores a fingerprint…*; *events about known accounts … carry no email address* | Test report |
| Admins are alerted to attacks | S: undetected credential stuffing (T-07) | [alerts.js](../src/security/alerts.js): 5+ failed logins or blocked requests per IP in 15 minutes; any lockout, forged payment or rejected upload in 24 hours | *admin pages show alerts for repeated failed logins and lockouts, and none before* | Test report; **(to take)** dashboard with an alert (`11-admin-dashboard.png` predates alerts) |

## 6. Data protection, secrets and operations

| Requirement | Threat (STRIDE) | Control | Test | Evidence |
|---|---|---|---|---|
| Customers can delete their account (Law 058/2021) | I: personal data kept without need; E/D: stolen session deletes account (T-48a) | Password-confirmed deletion; anonymisation in one transaction; audit log untouched ([routes/account.js](../src/routes/account.js)) | *the wrong password is refused…*; *anonymises personal data, ends every session, and keeps the audit log intact*; *administrators, and customers with orders still on their way, cannot delete…* | Test report; **(to take)** "Account deleted" page and the anonymised order in the admin panel |
| **SR-18** Dependencies pinned and scanned | E: vulnerable component (T-53) | Exact versions, lock file, `npm run audit` | `npm audit` | `npm audit` section of the test report (0 vulnerabilities) |
| **SR-19** Secrets outside the code | I: secret leak (T-50) | `.env` (git-ignored), app refuses weak secrets ([config.js](../src/config.js)) | *the app refuses to start without strong secrets*; *no secrets are hard-coded in the source code* | Test report |
| **SR-20** Least-privilege database | E: compromised app alters schema (T-45) | File mode 600; [postgres-least-privilege.sql](postgres-least-privilege.sql) | **Manual** review | The SQL script |
| **SR-21** Backups can be restored | D: data loss (T-44) | `npm run backup` and `--verify` ([backup.js](../scripts/backup.js)) | **Manual**: run backup, then `--verify` | **(to take)** "Restore test passed" output |
| **SR-22** Changes are controlled | T: untested code deployed | Branch, review, tests and audit ([README](../README.md) §6) | **Not automated** (no CI yet) | **(to do)** CI workflow file and a passing and a blocked run |

---

## Gaps this table shows

- **No automated test** for SR-20, SR-21 and SR-22. These rely on manual checks or a process.
- **Missing evidence:** the ZAP scan (SR-13), the CI runs (SR-22), and the screenshots marked **(to take)**.
- **2FA for customers** is not offered; only administrators use it (ADR-15).
