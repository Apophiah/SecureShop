# SecureShop: DREAD Risk Assessment

| | |
|---|---|
| SDLC phase | 2. Design (risk prioritisation) |
| Method | STRIDE classification + DREAD scoring + phase coverage check, following Usman and Niaz (2018) |
| Last updated | 14 December 2026 |
| Related documents | [threat-model.md](threat-model.md), [security-requirements.md](security-requirements.md), [architecture-decisions.md](architecture-decisions.md), [owasp-top10-mapping.md](owasp-top10-mapping.md) |

The [threat model](threat-model.md) classifies 56 threats with STRIDE and gives each a simple
High / Medium / Low judgement. This document adds the steps of the threat-modelling method in
**Usman, S. and Niaz, H. (2018), "Building Secure Web-Applications Using Threat Model"**,
*International Journal of Information Technology and Computer Science* 10(3), 52–62,
[doi:10.5815/ijitcs.2018.03.06](https://doi.org/10.5815/ijitcs.2018.03.06):

1. Security objectives
2. Application overview (assets)
3. Decomposition (entry points, exit points)
4. Threat identification and STRIDE classification
5. Threat trees
6. DREAD risk scoring
7. Coverage of threats in requirements, design and testing

STRIDE says **what kind** of threat something is. DREAD says **how dangerous** it is, so the
riskiest threats are fixed first.

---

## 1. Security objectives

| Objective | Meaning in SecureShop | Requirements |
|---|---|---|
| Confidentiality | Passwords, personal data and orders are seen only by their owner and admins; no card data kept | SR-01, SR-04, SR-07, SR-14, SR-15 |
| Integrity | Prices, orders and payments cannot be changed by the user | SR-09, SR-10, SR-12, SR-13, SR-14 |
| Availability | The shop stays up under floods and data can be restored | SR-03, SR-21 |
| Authentication | Users prove who they are; admins also use 2FA | SR-01, SR-02, SR-03, SR-05 |
| Authorization | Users reach only their own data; only admins reach `/admin` | SR-06, SR-07, SR-08 |
| Accountability | Every security event is recorded and cannot be denied | SR-16 |

## 2. Protected resources (assets)

| Asset | Why it matters |
|---|---|
| User login data | Password hashes, 2FA secrets and recovery codes give access to accounts |
| Customer personal data | Names, emails, delivery addresses |
| Order and payment information | Must stay trustworthy: right price, right owner, really paid |
| Product catalogue and stock | Prices and stock drive every order |
| Login session | The `ssid` cookie stands in for the password after login |
| Admin panel | Full control of products and orders |
| Audit log | The evidence trail for every security event |
| Secrets | `SESSION_SECRET`, `PAYMENT_SECRET` and the TLS key |
| Availability of the site | If it is down, no one can buy |

## 3. Entry and exit points

| Entry point | Who can reach it | Main check |
|---|---|---|
| HTTP port 3000 | Anyone | Redirects only; serves no content |
| HTTPS port 3443 | Anyone | TLS 1.2+, headers, rate limits |
| Login, register and reset pages | Anyone | Lockout, rate limit, same answer for every email |
| Search and product pages | Anyone | Prepared statements, output escaping |
| Cart, checkout and orders | Logged-in customers | CSRF token, ownership check, prices from database |
| Payment return URL | Logged-in customers | HMAC signature plus gateway lookup |
| Admin pages and image upload | Admins with 2FA | Role check, file type from bytes |
| Database file and `.env` | Server operating system only | File permissions, never served |

**Exit points:** HTML pages (all output escaped), error pages (reference id only),
`logs/app.log` (secrets redacted) and the audit log (no email addresses).

---

## 4. STRIDE classification

18 threats are classified in the paper's format: the 10 most dangerous attacks on an online
shop, plus every threat that is not fully closed. T-numbers refer to [threat-model.md](threat-model.md).

STRIDE: **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure,
**D**enial of service, **E**levation of privilege.

| ID | Threat | STRIDE | Mitigated | Entry point | Protected resource |
|---|---|---|---|---|---|
| D-01 | SQL injection in login or search (T-19, T-41) | T, I, E | Yes | Login, search | Database |
| D-02 | Cross-site scripting (T-20, T-40) | T, I, E | Yes | Search, product forms | Customer and admin sessions |
| D-03 | Price or total changed in a request (T-23) | T | Yes | Cart, checkout | Order information |
| D-04 | Forged "payment succeeded" return (T-28) | S, T | Yes | Payment return URL | Order and payment information |
| D-05 | Reading another customer's order by changing the id (T-24) | I | Yes | Orders | Customer personal data |
| D-06 | Password guessing and dictionary attack (T-06) | S | Yes | Login page | User login data |
| D-07 | Session hijacking with a stolen cookie (T-15) | S, E | Yes | HTTPS port | Login session |
| D-08 | Cross-site request forgery (T-17) | T | Yes | All forms | Orders, account |
| D-09 | Script uploaded disguised as an image (T-34) | E | Yes | Admin image upload | Server |
| D-10 | Stolen admin password (T-08) | S, E | Yes | Login page | Admin panel |
| D-11 | Flooding from many IP addresses (T-05) | D | Partly | HTTPS port | Availability |
| D-12 | Known flaw in a library exploited (T-53) | E | Partly | Any page | Whole server |
| D-13 | Secrets leaked in a shared copy of the folder (T-50) | I | Partly | `.env`, `certs/` | Secrets |
| D-14 | Credential stuffing spread over many IPs (T-07) | S | Partly | Login page | User login data |
| D-15 | Audit log rebuilt by someone with file access (T-47) | R, T | No | Database file | Audit log |
| D-16 | Backups copied while unencrypted (T-43) | I | No | Backup files | All data |
| D-17 | Data lost because backups are not scheduled (T-44) | D | Partly | Server disk | All data |
| D-18 | Account pre-hijacking at sign-up (T-09a) | S | Partly | Register page | Customer account |

---

## 5. DREAD risk ratings

Each threat is scored from 1 to 3 on five questions, **as if SecureShop had no protection
against it** (inherent risk). The total (5–15) gives the rating: **12–15 High**, **8–11 Medium**,
**5–7 Low**. "Residual" is the risk that remains with SecureShop's controls in place.

| Factor | 1 (low) | 3 (high) |
|---|---|---|
| **D**amage: how bad is a successful attack? | Minor inconvenience | Data stolen, money lost or full control |
| **R**eproducibility: does it work every time? | Rarely, needs luck | Every time |
| **E**xploitability: how much skill is needed? | Expert with special access | Anyone with a browser |
| **A**ffected users: how many are hit? | One user | All users |
| **D**iscoverability: how easy is it to find? | Very hard to find | Obvious or widely known |

| ID | Threat | D | R | E | A | D | Total | Inherent | Residual |
|---|---|---|---|---|---|---|---|---|---|
| D-01 | SQL injection | 3 | 3 | 3 | 3 | 3 | 15 | High | Low |
| D-02 | Cross-site scripting | 3 | 3 | 2 | 3 | 3 | 14 | High | Low |
| D-03 | Price changed in a request | 3 | 3 | 3 | 2 | 3 | 14 | High | Low |
| D-05 | Reading another customer's order | 2 | 3 | 3 | 3 | 3 | 14 | High | Low |
| D-06 | Password guessing | 3 | 3 | 2 | 2 | 3 | 13 | High | Low |
| D-09 | Script uploaded as an image | 3 | 3 | 2 | 3 | 2 | 13 | High | Low |
| D-11 | Flooding from many IPs | 2 | 3 | 2 | 3 | 3 | 13 | High | Medium |
| D-13 | Secrets in a shared folder copy | 3 | 3 | 2 | 3 | 2 | 13 | High | Medium |
| D-04 | Forged payment return | 3 | 3 | 2 | 2 | 2 | 12 | High | Low |
| D-10 | Stolen admin password | 3 | 2 | 2 | 3 | 2 | 12 | High | Low |
| D-12 | Library flaw exploited | 3 | 2 | 2 | 3 | 2 | 12 | High | Medium |
| D-07 | Session hijacking | 3 | 2 | 2 | 2 | 2 | 11 | Medium | Low |
| D-08 | Cross-site request forgery | 2 | 3 | 2 | 2 | 2 | 11 | Medium | Low |
| D-14 | Credential stuffing over many IPs | 2 | 3 | 2 | 2 | 2 | 11 | Medium | Medium |
| D-16 | Unencrypted backups copied | 3 | 2 | 1 | 3 | 1 | 10 | Medium | Medium |
| D-15 | Audit log rebuilt | 2 | 2 | 1 | 3 | 1 | 9 | Medium | Medium |
| D-17 | Data lost, no scheduled backup | 3 | 1 | 1 | 3 | 1 | 9 | Medium | Medium |
| D-18 | Account pre-hijacking | 2 | 1 | 1 | 1 | 1 | 6 | Low | Low |

11 of the 18 threats are High before controls. With SecureShop's controls none is still High;
the seven still at Medium (D-11 to D-17) are the upgrade list in section 8. The scores are a
judgement for a small shop on one server; the paper gives the method but no fixed scale.

---

## 6. Threat tree: stealing a login

Adapted from the paper's Threat 8, *disclosure of login information*. An attacker needs both a
valid email and the password. Each leaf names the control that blocks it.

```mermaid
flowchart TD
    ROOT["Steal a SecureShop login"]
    E["1. Get a valid email address"]
    P["2. Get the password"]
    ROOT --> E
    ROOT --> P
    E --> E1["Read it from an error message<br/>BLOCKED: same answer for every email (SR-03)"]
    E --> E2["Trick the user into telling it<br/>NOT BLOCKED BY CODE: user awareness"]
    P --> P1["Guess a common password<br/>BLOCKED: common passwords refused (SR-02)"]
    P --> P2["Brute-force the login page<br/>BLOCKED: lockout after 5 tries, 10 per IP (SR-03)"]
    P --> P3["Sniff it on the network<br/>BLOCKED: HTTPS only, HSTS (SR-04)"]
    P --> P4["Read it from the database<br/>BLOCKED: only bcrypt hashes stored (SR-01)"]
    P --> P5["Trick an admin into telling it<br/>BLOCKED: admins also need a 2FA code (ADR-15)"]
```

Six of the seven paths are blocked in code. Tricking a customer can only be reduced by user
awareness; for admins the same trick fails because a password alone does not open `/admin`.

---

## 7. Coverage in requirements, design and testing

The paper's formula: **coverage = threats handled in the phase ÷ total threats × 100**,
applied to the paper's list of 21 standard web threats.

| Phase | SecureShop | XCMS (application in the paper) |
|---|---|---|
| Requirements | 20 of 21 (95.2%) | 5 of 22 (22.73%) |
| Design | 21 of 21 (100%) | 5 of 22 (22.73%) |
| Testing | 19 of 21 (90.5%) | 5 of 22 (22.73%) |

| # | Threat from the paper | Requirement | Design | Automated test |
|---|---|---|---|---|
| 1 | Cross-site scripting | SR-11 | ADR-06, T-20, T-40 | Yes |
| 2 | SQL injection | SR-10 | ADR-05, T-19, T-41 | Yes |
| 3 | Canonicalization (path tricks) | SR-17 | T-21 | Yes (path traversal) |
| 4 | Query string manipulation | SR-07 | T-24 | Yes (other customer's order) |
| 5 | Form field manipulation | SR-13 | T-12, T-23 | Yes (price ignored) |
| 6 | Network eavesdropping | SR-04 | ADR-01, T-03 | Yes (HTTPS redirect, HSTS) |
| 7 | Brute force attacks | SR-03 | T-06 | Yes (lockout, 429) |
| 8 | Dictionary attacks | SR-02 | T-06 | Yes (common passwords refused) |
| 9 | Disclosure of confidential data | SR-07, SR-14 | T-24, T-30 | Yes (no card stored) |
| 10 | Data tampering | SR-14, SR-16 | ADR-09, T-28 | Yes (forged payment) |
| 11 | Clear-text configuration secrets | SR-19 | ADR-12, T-50 | Yes (no hard-coded secrets) |
| 12 | Over-privileged accounts | SR-20 | ADR-04, T-45 | **No: manual review only** |
| 13 | Sensitive data in storage | SR-01 | ADR-07, T-42, T-43 | Yes (bcrypt hashes) |
| 14 | Sensitive data in memory | **None** | T-30 (card data held only in memory) | **No** |
| 15 | Information disclosure | SR-15 | ADR-14, T-51 | Yes (no stack traces) |
| 16 | Session hijacking | SR-05 | ADR-02, T-15 | Yes (cookie flags) |
| 17 | Session replay | SR-05 | T-14, T-16 | Yes (new session id, logout) |
| 18 | Revealing system details | SR-15 | T-51 | Yes (generic errors) |
| 19 | Denial of service | SR-03 | T-05, T-35 | Yes (login 429, upload size) |
| 20 | User denies an operation | SR-16 | ADR-10, T-32, T-37 | Yes (audit log) |
| 21 | Attack without a trace | SR-16 | T-46, T-47 | Yes (audit chain verifies) |

As in the paper, the gap starts at the **requirements** phase: threat 14 has no requirement,
and it is also the threat with no test.

---

## 8. Upgrades, ordered by DREAD score

| Priority | Threat | DREAD | Upgrade | Where |
|---|---|---|---|---|
| 1 | D-11 Flooding from many IPs | 13 | Shared rate-limit store (e.g. Redis); reverse proxy or CDN that absorbs floods | `src/app.js` |
| 2 | D-13 Secrets in a shared folder copy | 13 | Gitleaks on every commit; never zip `.env` or `certs/`; rotate shared secrets | CI workflow, `.gitignore` |
| 3 | D-12 Library flaw exploited | 12 | `npm audit` and Semgrep on every push; Dependabot | `.github/workflows/security.yml` |
| 4 | D-14 Credential stuffing over many IPs | 11 | Email or push critical alerts; per-account alert independent of IP | `src/security/alerts.js` |
| 5 | D-16 Unencrypted backups | 10 | Encrypt backup files with a key kept off the server | `scripts/backup.js` |
| 6 | D-15 Audit log rebuilt | 9 | Copy the latest audit hash off the server on a schedule | `src/security/audit.js`, `scripts/verify-audit.js` |
| 7 | D-17 Data lost, no scheduled backup | 9 | Schedule `npm run backup` daily; test a restore monthly | README deployment checklist |
| 8 | Coverage gap: sensitive data in memory | – | New **SR-23**: card data and secrets never reach logs, crash dumps or error reports; core dumps off in production | `security-requirements.md`, `src/security/logger.js` |
| 9 | Coverage gap: over-privileged accounts | – | Automated **SR-20** test of database file permissions; PostgreSQL least-privilege role in production | `tests/security.test.js` |

Each upgrade should pass through all three phases, as the paper recommends: write the
requirement, record the design decision, add a test. With upgrades 8 and 9, SecureShop would
cover all 21 of the paper's threats in every phase.
