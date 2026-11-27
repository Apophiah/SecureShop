# SecureShop: OWASP Top 10 Mapping

| | |
|---|---|
| SDLC phase | 2. Design |
| Primary mapping | [OWASP Top 10:2025](https://top10.owasp.org/2025) |
| Secondary mapping | OWASP Top 10:2021 |
| Last updated | 26 November 2026 |
| Related documents | [security-requirements.md](security-requirements.md), [threat-model.md](threat-model.md) |

Each row says how SecureShop handles one OWASP risk, where the code is, how it is tested, and what is
still missing. Test names refer to [tests/security.test.js](../tests/security.test.js).

**Status:** ✅ handled · 🟡 partly handled · ❌ not handled

---

## 1. OWASP Top 10:2025

| OWASP 2025 | 2021 equivalent | Status | How SecureShop handles it | Code | Tests / evidence | Gaps |
|---|---|---|---|---|---|---|
| [**A01:2025 Broken Access Control**](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) | A01, and A10 (SSRF), which is now part of A01 | ✅ | Deny by default: everything after the public routes needs login. `requireRole('admin')` guards `/admin`; `requireRole('customer')` guards shopping. Every order query checks `user_id` (no IDOR); other users' orders give 404 and are audited. Admin pages are `no-store`. CSRF tokens. Path-traversal-safe image route. Open-redirect-safe `returnTo`. **SSRF:** the app never fetches a URL supplied by a user; the payment gateway is called in-process and redirect targets come from configuration. | [app.js](../src/app.js), [security/auth.js](../src/security/auth.js), [routes/orders.js](../src/routes/orders.js), [routes/auth.js](../src/routes/auth.js) (`safeReturnTo`) | SR-06, SR-07, SR-08, SR-12, SR-17 tests | None known. When a real payment provider is added, its API URL must come from configuration only. |
| [**A02:2025 Security Misconfiguration**](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) | A05 | 🟡 | Helmet headers (CSP, HSTS, `X-Frame-Options`, `nosniff`, Referrer-Policy); Permissions-Policy; `X-Powered-By` removed; cookie renamed from `connect.sid`; no default accounts (random passwords at setup); static folder has no index and denies dotfiles; `trust proxy` off; the app refuses to start with weak secrets. | [app.js](../src/app.js), [config.js](../src/config.js), [scripts/setup.js](../scripts/setup.js) | SR-04, SR-19 tests | The production hardening checklist in the README is not yet done. Development and production differ only in HSTS duration. |
| [**A03:2025 Software Supply Chain Failures**](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/) | A06 (expanded) | 🟡 | 10 direct dependencies at exact versions (`.npmrc` `save-exact`); `package-lock.json` pins everything below them; `npm run audit` (0 vulnerabilities on 25 November 2026); in-house session store to avoid another package. | [package.json](../package.json), [.npmrc](../.npmrc) | [test-report.txt](test-report.txt) | No CI pipeline, so nothing guarantees that what is deployed was built and tested from the lock file. No Dependabot, no scheduled audit, no secret scanning (Gitleaks), no SAST. |
| [**A04:2025 Cryptographic Failures**](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/) | A02 | ✅ | HTTPS only, TLS 1.2+, HSTS. bcrypt cost 12 for passwords. Reset tokens are 256-bit random, stored as SHA-256. Payment results signed with HMAC-SHA256; constant-time comparisons. No card data stored. Secrets of at least 32 characters required. | [server.js](../src/server.js), [passwords.js](../src/security/passwords.js), [payments.js](../src/payments.js), [config.js](../src/config.js) | SR-01, SR-04, SR-14, SR-19 tests | Development certificate is self-signed. Database and backups are not encrypted at rest. |
| [**A05:2025 Injection**](https://top10.owasp.org/2025/A05_2025-Injection/) | A03 | ✅ | Prepared statements with bound parameters only; LIKE wildcards escaped; `trusted_schema = OFF`. EJS escapes all output; strict CSP with no inline scripts (XSS). Server-side validation of every field. | [db.js](../src/db.js), [routes/shop.js](../src/routes/shop.js), [validate.js](../src/security/validate.js), [app.js](../src/app.js) (CSP) | SR-09, SR-10, SR-11 tests | Validation is hand-written rather than a schema library (zod or joi). |
| [**A06:2025 Insecure Design**](https://top10.owasp.org/2025/A06_2025-Insecure_Design/) | A04 | 🟡 | Security requirements (SR-01 to SR-22), abuse cases and a STRIDE threat model. Business rules enforced on the server: prices from the database, order status allow-list, stock taken in one transaction, fail-safe payment handling. | [routes/orders.js](../src/routes/orders.js), [routes/admin.js](../src/routes/admin.js) | SR-13, SR-14 tests; [threat-model.md](threat-model.md) | The threat model was written after the code, not before. |
| [**A07:2025 Authentication Failures**](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/) | A07 (renamed from "Identification and Authentication Failures") | 🟡 | Password policy with a common-password list; lockout after 5 failures; per-IP rate limit; no account enumeration on login or reset; session regenerated at login; idle timeout; logout destroys the session; password change and reset end other sessions; single-use reset links. No enumeration on sign-up either: accounts are created only from an emailed confirmation link, and the response is the same for new and registered emails. **Administrators must use two-factor authentication** (authenticator app, RFC 6238), with single-use codes, hashed recovery codes and wrong codes counting towards the lockout. | [routes/auth.js](../src/routes/auth.js), [routes/mfa.js](../src/routes/mfa.js), [totp.js](../src/security/totp.js), [routes/account.js](../src/routes/account.js), [passwords.js](../src/security/passwords.js) | SR-02, SR-03, SR-05 tests; password-reset, registration and *Two-factor authentication* tests | Customers cannot use 2FA. First 2FA enrolment trusts the password. Rate limits reset when the server restarts. |
| [**A08:2025 Software or Data Integrity Failures**](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/) | A08 | 🟡 | HMAC-signed payment results confirmed with a server-side lookup. Hash-chained, append-only audit log. Upload type checked from the file bytes. Sessions stored server-side, so no client-side data is trusted. | [payments.js](../src/payments.js), [audit.js](../src/security/audit.js), [upload.js](../src/security/upload.js) | SR-14, SR-16, SR-17 tests | The audit chain can be rebuilt by someone with write access to the database file (T-47 in the threat model). |
| [**A09:2025 Security Logging and Alerting Failures**](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/) | A09 (renamed from "… Monitoring Failures") | 🟡 | 34 audited event types (logins, failures, lockouts, 2FA, rate limits, access denied, CSRF rejections, payments, admin changes, account deletion), with user, IP and time and no email addresses. Tamper-evident, with an integrity check in the admin panel. **Alerts** on the admin dashboard and audit page: 5+ failed logins or blocked requests from one IP in 15 minutes; any lockout, wrong admin 2FA code, 2FA enrolment or reset, recovery-code login, forged payment result or rejected upload in 24 hours. Error log with secrets redacted. | [audit.js](../src/security/audit.js), [alerts.js](../src/security/alerts.js), [logger.js](../src/security/logger.js), [views/admin/audit.ejs](../views/admin/audit.ejs) | SR-16 tests; *Security alerts* test; `npm run verify-audit-log` | Alerts are only seen when an admin opens the panel; nothing is emailed or pushed. Per-IP thresholds miss attacks spread over many addresses. Only the last 300 events are listed. |
| [**A10:2025 Mishandling of Exceptional Conditions**](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) | New in 2025 | ✅ | **Fail closed** everywhere: a missing or weak secret stops start-up; a missing TLS certificate stops start-up; a bad, missing or unverifiable payment signature never confirms an order; if any item is out of stock, the paid-order transaction rolls back completely. **Generic errors:** the final error handler shows only a reference id and logs details privately; if the error page itself fails, plain text is sent instead of Express's default stack trace. Oversized bodies and uploads give a clean 4xx. Async route errors are passed to the error handler with `try` / `next(err)`. | [app.js](../src/app.js) (error handler), [config.js](../src/config.js), [routes/orders.js](../src/routes/orders.js) (`/payment/return`), [routes/admin.js](../src/routes/admin.js) (`parseUpload`) | SR-14 and SR-15 tests; SR-19 *refuses to start* test | If stock runs out after payment, the order fails but the customer is not refunded automatically (a real provider integration must handle this). Log writes are fire-and-forget, so a full disk would silently drop `app.log` lines. |

---

## 2. Secondary: OWASP Top 10:2021

For readers working from the 2021 list. The details for each row are in the 2025 table above.

| OWASP 2021 | Status | See 2025 row |
|---|---|---|
| A01:2021 Broken Access Control | ✅ | A01:2025 |
| A02:2021 Cryptographic Failures | ✅ | A04:2025 |
| A03:2021 Injection | ✅ | A05:2025 |
| A04:2021 Insecure Design | 🟡 | A06:2025 |
| A05:2021 Security Misconfiguration | 🟡 | A02:2025 |
| A06:2021 Vulnerable and Outdated Components | 🟡 | A03:2025 (wider in 2025: covers the whole build and delivery chain, not only component versions) |
| A07:2021 Identification and Authentication Failures | 🟡 | A07:2025 |
| A08:2021 Software and Data Integrity Failures | 🟡 | A08:2025 |
| A09:2021 Security Logging and Monitoring Failures | 🟡 | A09:2025 |
| A10:2021 Server-Side Request Forgery | ✅ (not applicable: no user-supplied URLs are fetched) | Part of A01:2025 |

## 3. What changed between 2021 and 2025

From the OWASP introduction page ([top10.owasp.org/2025/0x00_2025-Introduction](https://top10.owasp.org/2025/0x00_2025-Introduction/)):

- **SSRF** (A10:2021) is now part of **A01 Broken Access Control**.
- **A03 Software Supply Chain Failures** is an expansion of *Vulnerable and Outdated Components*.
- **A07** and **A09** were renamed (*Authentication Failures*; *Logging and **Alerting** Failures*).
- **A10 Mishandling of Exceptional Conditions** is new.
- **Security Misconfiguration** moved up from #5 to #2.

For SecureShop, the 2025 changes mainly sharpen two existing gaps: **supply chain** (no CI, no
automated scanning) and **alerting** (alerts now appear in the admin panel, but nobody is notified outside it).
