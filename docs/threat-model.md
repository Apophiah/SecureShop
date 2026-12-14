# SecureShop: Threat Model

| | |
|---|---|
| SDLC phase | 2. Design |
| Method | STRIDE per component, on a data-flow diagram |
| Last updated | 26 November 2026 |
| Related documents | [dread-risk-assessment.md](dread-risk-assessment.md), [security-requirements.md](security-requirements.md), [architecture-decisions.md](architecture-decisions.md), [owasp-top10-mapping.md](owasp-top10-mapping.md) |

This model describes SecureShop **as it is built today**: one Node.js process with SQLite on one
server, and a sandbox payment gateway simulated inside that process. Where a real deployment would
look different, that is noted.

---

## 1. Data-flow diagram

The dashed boxes are **trust boundaries**: places where data passes from something less trusted to
something more trusted, and where a check must happen.

```mermaid
flowchart LR
    subgraph TB0["TB-0 Internet (untrusted)"]
        V["Visitor / customer browser"]
        A["Administrator browser"]
    end

    subgraph TB1["TB-1 SecureShop server: Node.js process"]
        R["HTTP listener :3000<br/>redirect only"]
        subgraph APP["Express app, HTTPS :3443"]
            MW["Middleware<br/>Helmet, rate limits, body limits,<br/>session, CSRF, loadUser"]
            PUB["Public routes<br/>catalogue, search, images,<br/>register, login, reset"]
            CUS["Customer routes<br/>cart, checkout, orders,<br/>payment return, account"]
            ADM["Admin routes /admin<br/>products, uploads, orders, audit"]
        end
        subgraph TB2["TB-2 Payment gateway zone (simulated in-process)"]
            GW["Sandbox gateway<br/>/sandbox-gateway/pay/:ref"]
        end
    end

    subgraph TB3["TB-3 Server file system"]
        DB[("SQLite secureshop.db<br/>users, orders, sessions,<br/>audit_log, gateway_sessions")]
        UP[/"uploads/ product images"/]
        LG[/"logs/ app.log, outbox.log"/]
        SEC[/".env secrets, certs/ TLS key"/]
    end

    V -->|"HTTP (plain)"| R
    R -->|"301 to HTTPS"| V
    V <-->|"HTTPS, TLS 1.2+<br/>cookie ssid + CSRF token"| MW
    A <-->|"HTTPS, TLS 1.2+<br/>admin role required"| MW
    MW --> PUB
    MW -->|"requireLogin + role customer"| CUS
    MW -->|"requireRole admin"| ADM
    CUS -->|"redirect with ref"| GW
    GW -->|"HMAC-signed status<br/>via browser redirect"| CUS
    CUS -->|"server-side status lookup"| GW
    PUB -->|"prepared statements"| DB
    CUS -->|"prepared statements"| DB
    ADM -->|"prepared statements"| DB
    GW -->|"ref, amount, status only"| DB
    ADM -->|"validated image bytes"| UP
    PUB -->|"validated file name"| UP
    MW -->|"redacted errors"| LG
    PUB -->|"reset links (dev)"| LG
    APP -.->|"read at start-up"| SEC
```

### Trust boundaries

| ID | Boundary | What crosses it | What is checked at the boundary |
|---|---|---|---|
| **TB-0 → TB-1** | Internet to server | Every HTTP(S) request: forms, query strings, cookies, uploads | TLS; security headers; rate limits; size limits; session lookup; CSRF token; login and role; server-side validation |
| **Customer ↔ admin** (inside TB-1) | Customer area to admin area | Requests to `/admin/*` | `requireRole('admin')` on every request |
| **TB-1 ↔ TB-2** | Shop to payment gateway | Payment reference and amount out; signed status back | HMAC-SHA256 signature; ownership of the order; order still pending; amount re-checked with the gateway |
| **TB-1 → TB-3** | App to files and database | SQL, image bytes, log lines | Prepared statements; magic-byte image check and random names; log redaction; file permissions (mode 600) |

> **About TB-2.** In this project the gateway runs in the **same process and database** as the
> shop, so TB-2 is a *logical* boundary only. The code treats it as external (signed messages,
> separate tables, no shared variables). In a real deployment it would be a separate company's
> server, and TB-2 would be a real network boundary.

### Payment flow

```mermaid
sequenceDiagram
    autonumber
    participant B as Customer browser
    participant S as SecureShop (orders.js)
    participant G as Sandbox gateway (gateway.js)
    participant D as SQLite

    B->>S: POST /checkout (CSRF token, address)
    S->>D: Prices from DB, insert order (pending_payment)
    S->>D: Create gateway session (ref, amount)
    S-->>B: 302 to /sandbox-gateway/pay/ref
    B->>G: POST card number, expiry, CVC (CSRF token)
    G->>D: Set session status (succeeded / declined)
    Note over G: Card details discarded, never stored or logged
    G-->>B: 302 to /payment/return?ref&status&sig (HMAC)
    B->>S: GET /payment/return
    S->>S: Verify HMAC, ref belongs to this user, order still pending
    S->>D: Look up gateway session, compare status and amount
    S->>D: One transaction: take stock, mark paid
    S-->>B: 302 to /orders/id
```

---

## 2. STRIDE threats per component

Risk is a simple judgement of likelihood × impact for this project, **after** the existing
controls: **H** high, **M** medium, **L** low. "Status" says whether the control is in place.
For numeric **DREAD** scores of the main threats, a threat tree and a check of threat coverage in
requirements, design and testing, see [dread-risk-assessment.md](dread-risk-assessment.md).

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure,
**D**enial of service, **E**levation of privilege.

### 2.1 Browser ↔ server connection (TB-0 → TB-1)

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-01 | S | A fake site or a network attacker impersonates SecureShop. | HTTPS with TLS 1.2+; HSTS. | ✅ In place. Development uses a self-signed certificate, so users click through a warning; production needs a trusted certificate. | M (dev) / L (prod) |
| T-02 | T | A network attacker changes requests or responses in transit. | TLS on every page; HTTP only redirects. | ✅ | L |
| T-03 | I | Session cookie or passwords sniffed on plain HTTP. | `Secure` cookie; HTTP listener never serves content; HSTS. | ✅ | L |
| T-04 | T | The redirect listener is abused to send users to an attacker's site via a forged `Host` header. | Redirect target uses the configured `PUBLIC_HOST`, never the request header. | ✅ | L |
| T-05 | D | Flooding the server with requests or very large bodies. | Global limit of 600 requests per IP per 15 minutes; 20 KB body limit; 50 fields; 2 MB uploads. | ✅ Partial: limits are in memory and per IP, so a distributed attack is not stopped. | M |

### 2.2 Authentication (register, login, reset, account)

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-06 | S | Password guessing or credential stuffing against one account. | Lockout after 5 failures for 15 minutes; 10 attempts per IP per 15 minutes; strong password policy. | ✅ | L |
| T-07 | S | Credential stuffing spread across many accounts and IPs. | Per-account lockout limits each account; the global rate limit applies. | ✅ Partial: admin pages alert on 5+ failed logins from one IP in 15 minutes and on any lockout. An attack spread over many IP addresses stays below the per-IP threshold, and alerts are only seen when an admin opens the panel (no email or push). | M |
| T-08 | S | Stolen admin password gives full admin access. | Strong random admin password at setup; lockout. | ✅ Since 27 November 2026: authenticator-app 2FA required for admins (ADR-15); wrong codes count towards lockout; codes single-use; secret encrypted. Residual: an admin who has never enrolled could be enrolled first by someone with their password (`mfa_enrolled` alert). | L |
| T-09 | I | Account enumeration through login or reset responses or timing. | Same message for unknown email and wrong password; dummy bcrypt for unknown accounts; same reset response. | ✅ Since 26 November 2026, registration also answers the same for new and registered emails (account created only from an emailed confirmation link; bcrypt runs in both cases). | L |
| T-09a | S | Account pre-hijacking: an attacker signs up with a victim's email, hoping the victim confirms the link and then uses an account whose password the attacker knows. | The link only goes to the victim's inbox; the confirm page shows the email and says to ignore it if they did not sign up; a password reset removes the attacker's access. | ⚠️ Residual risk if the victim confirms a sign-up they did not make. Asking for the password only after confirmation would remove it. | L |
| T-10 | S | Attacker guesses or reuses a password-reset link. | 256-bit random token, stored hashed, single use, expires in 30 minutes, all links cancelled after use. | ✅ | L |
| T-11 | I | Reset links leak from `logs/outbox.log`. | Folder not served; file mode 600. | ⚠️ Development-only design: the file holds live links. A real email provider is needed in production. | L (dev) |
| T-12 | E | A user registers as an admin by adding `role=admin` to the form. | The insert hard-codes `'customer'`; the database `CHECK` allows only two roles. | ✅ | L |
| T-13 | D | Attacker locks a victim out by failing 5 logins on purpose. | Lockout is temporary (15 minutes). | ⚠️ Accepted trade-off of per-account lockout. | L |

### 2.3 Sessions (middleware, session store)

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-14 | S | Session fixation: the attacker plants a session id before login. | `req.session.regenerate()` at login and at password change. | ✅ | L |
| T-15 | S | Session hijacking through a stolen cookie. | `HttpOnly`, `Secure`, `SameSite=Strict`; 30-minute idle timeout; logout destroys the session on the server. | ✅ | L |
| T-16 | E | Session still works after the user's role is changed or password is reset. | `loadUser` logs the session out if the role changed or the password changed after login. | ✅ | L |
| T-17 | T | Cross-site request forgery. | Synchronizer token on every POST (constant-time comparison); `SameSite=Strict`. | ✅ | L |
| T-18 | D | Every anonymous visit creates a session row (`saveUninitialized: true`), so a flood fills the database. | Global rate limit; expired sessions purged every 15 minutes. | ⚠️ Accepted: needed for the cart and CSRF token. | L |

### 2.4 Public catalogue and search

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-19 | T / I | SQL injection in search. | Bound parameter; LIKE wildcards escaped; 100-character limit. | ✅ | L |
| T-20 | E | Reflected XSS through the search term. | Output escaping; CSP `script-src 'self'`. | ✅ | L |
| T-21 | I | Path traversal through `/images/:name` to read `.env` or the database. | Strict file-name pattern; `sendFile` with a fixed root; dotfiles denied. | ✅ | L |
| T-22 | I | Clickjacking. | `frame-ancestors 'none'`; `X-Frame-Options: DENY`. | ✅ | L |

### 2.5 Customer area (cart, checkout, orders, payment return)

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-23 | T | Customer changes the price or total in a request. | Prices only from the database; client values ignored. | ✅ | L |
| T-24 | I | IDOR: a customer reads another customer's order by changing the id. | `WHERE id = ? AND user_id = ?`; 404; audited. | ✅ | L |
| T-25 | T | Invalid quantities (negative, huge, decimals) or more than in stock. | Whole numbers 1–20; capped at stock; database `CHECK` constraints. | ✅ | L |
| T-26 | T | Race: two customers pay for the last item at once. | Stock is taken in one transaction with `stock >= ?`; if any item is short, nothing is taken and the order fails. | ✅ In this demo the customer is not refunded automatically (comment in code). | L |
| T-27 | E | An administrator uses customer routes to buy. | `requireRole('customer')` on cart, checkout, orders and gateway. | ✅ | L |

### 2.6 Payment gateway (TB-2)

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-28 | S / T | Forged "payment succeeded" return. | HMAC-SHA256 over ref, status and amount with `PAYMENT_SECRET`; constant-time comparison; status also looked up from the gateway; amount compared. | ✅ | L |
| T-29 | T | Replay of a genuine success URL on another order. | Signature covers ref and amount; new ref per attempt; ref must belong to this user; order must still be pending. | ✅ | L |
| T-30 | I | Card data stored or logged. | Card fields only in memory; logger redacts card-like numbers; tested against the DB file and logs. | ✅ for the sandbox. **With real cards, the in-process gateway would bring the shop server into PCI DSS scope.** See [security-requirements.md §4.2](security-requirements.md#42-pci-dss-payment-card-industry-data-security-standard). | L (sandbox) |
| T-31 | T | A customer who learns another customer's payment ref completes or declines that gateway session. | Refs are 96-bit random, so guessing is not practical. The other customer's order is not changed, because the return handler checks ownership; they can retry with "Pay now". | ⚠️ Gateway sessions are not bound to a user. Acceptable for a simulated third party; low impact. | L |
| T-32 | R | A customer denies having paid, or the shop denies receiving payment. | `payment_success`, `payment_failed`, `payment_signature_invalid` audited with user, IP and order. | ✅ | L |

### 2.7 Admin area

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-33 | E | A customer reaches admin functions. | `requireRole('admin')` on the whole `/admin` router; 403; audited. | ✅ | L |
| T-34 | E | Upload of a script or web shell disguised as an image. | Magic-byte check (PNG, JPEG, WebP); random name; stored outside `public/`; fixed content type; `nosniff`. | ✅ | L |
| T-35 | D | Very large upload fills memory or disk. | Multer 2 MB limit, one file; memory storage only for that size. | ✅ | L |
| T-36 | T | Admin moves an order to an invalid status. | Allow-list of transitions; optimistic `AND status = ?`. | ✅ | L |
| T-37 | R | Admin denies changing a price or removing a product. | `product_created`, `product_updated` (old and new price and stock), `product_removed`, `product_restored`, `order_status_changed` audited. | ✅ | L |
| T-38 | I | Admin pages cached by the browser or a proxy on a shared computer. | `Cache-Control: no-store`. | ✅ | L |
| T-39 | I | Admins see password hashes. | No admin query selects `password_hash`; tested. | ✅ | L |
| T-40 | E | Stored XSS from product names or customer addresses runs in the admin's browser. | Output escaping; CSP. | ✅ | L |

### 2.8 SQLite database

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-41 | T / I | SQL injection anywhere. | Prepared statements only; `trusted_schema = OFF`. | ✅ | L |
| T-42 | I | Database file copied by another local user or a web request. | File mode 600; outside `public/`; never served. | ✅ On Windows, `chmod` has limited effect; NTFS permissions would need to be set separately. | M (Windows) / L |
| T-43 | I | Backups leak. | Backup files mode 600; README advises off-server copies. | ⚠️ Backups are **not encrypted**. | M |
| T-44 | D | Data loss from disk failure, ransomware or mistakes. | `npm run backup` with a tested restore. | ⚠️ Not scheduled automatically. | M |
| T-45 | E | The app account can alter or drop tables. | SQLite: no users; schema only at setup. PostgreSQL: least-privilege role script. | ✅ Partial: in SQLite the app process can still do anything to the file. | M |

### 2.9 Audit log

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-46 | R / T | An insider edits or deletes audit rows. | Triggers block UPDATE and DELETE; hash chain detects changes; integrity check in admin panel and `npm run verify-audit-log`. | ✅ | L |
| T-47 | R / T | Someone with write access to the database file **drops the triggers and rebuilds the whole chain**, or replaces the file. | None. The chain has no secret key and is not anchored outside the server. | ❌ **Residual risk.** Mitigation would be to copy the latest hash off the server regularly, or sign entries with a key the app does not hold. | M |
| T-48 | I | Personal data in the audit log (emails, IP addresses); a password typed into the email field could be stored permanently. | No emails are written: user id for accounts, a keyed 16-character fingerprint for unknown emails. Account deletion leaves new entries unlinkable to a person. Admin-only access. | ✅ Partial: IP addresses remain, and entries from before 26 November 2026 may contain emails (cannot be changed without breaking the chain). | L |
| T-48a | E / D | A stolen session is used to delete the customer's account. | Current password required; CSRF token; refused while orders are paid or shipped; `account_delete_refused` and `account_deleted` audited. | ✅ | L |
| T-49 | D | Audit table grows without limit. | None. | ⚠️ No retention policy. | L |

### 2.10 Logs, secrets and the host

| # | STRIDE | Threat | Control | Status | Risk |
|---|---|---|---|---|---|
| T-50 | I | Secrets committed to version control or shared in a zip. | `.env` and `certs/` git-ignored; random secrets; tests check that no secret appears in `src/`. | ⚠️ No Gitleaks scan. Copies of the project folder include `.env` and the TLS key. | M |
| T-51 | I | Stack traces or SQL errors shown to users. | Generic error pages with a reference id; details only in `logs/app.log`. | ✅ | L |
| T-52 | I | Passwords or tokens written to `logs/app.log`. | Key-based and pattern-based redaction. | ✅ | L |
| T-53 | E | A vulnerable dependency is exploited. | 10 pinned dependencies; `npm audit` reported 0 vulnerabilities on 25 November 2026. | ⚠️ No automated or scheduled scanning. | M |
| T-54 | S | Wrong client IP behind a reverse proxy makes rate limits and audit IPs useless. | `trust proxy` is `false` (correct when exposed directly). | ⚠️ Must be configured if a reverse proxy is added. | L |

---

## 3. Summary of residual risks

These are the threats that are **not** fully handled today, in rough order of priority:

| Priority | Threat | Suggested next step |
|---|---|---|
| 1 | T-53 No automated dependency scanning; T-07 alerts only shown in the admin panel | CI with `npm audit`, Semgrep and Gitleaks; Dependabot; optionally email critical alerts to the Incident Lead |
| 2 | T-47 Audit chain can be fully rebuilt by someone with file access | Export the latest chain hash off the server on a schedule |
| 3 | T-43, T-44 Backups not encrypted and not scheduled | Encrypt backup files; schedule `npm run backup` |
| 4 | T-30 In-process gateway would be in PCI DSS scope with real cards | Use a real provider's hosted page before any live payment |
| 5 | T-50 Secrets present in shared copies of the folder | Gitleaks; never zip `.env` or `certs/` |
| 6 | T-05 In-memory, per-IP rate limits | Shared store (for example Redis) if more than one server is used |
| 7 | T-08 residual: first 2FA enrolment trusts the password | Admin enrols immediately after `npm run setup`; watch the `mfa_enrolled` alert |

## 4. Assumptions

- The server operating system and the Node.js runtime are patched and trusted.
- Only the account that runs SecureShop can read the project folder.
- The demo is run on `localhost` or a single server without a reverse proxy.
- Administrators are trusted not to be malicious, but their accounts can be stolen (T-08).
