SecureShop – Secure SDLC Checklist
Nov 26, 2026 · @Coder
This checklist covers security in all six SDLC phases of SecureShop; tick each item once it is done and its evidence is saved in docs/.
For every ticked item, keep one piece of evidence: a document, a screenshot, a test result or a scan report. Then add a row for it to the traceability table at the end, so each requirement links to its threat, control, test and evidence.
1. Requirements
Define what "secure" means for SecureShop before building anything.
[ ] Write a security requirements list (e.g. passwords hashed with bcrypt/argon2; account locks after 5 failed logins; admin pages need the admin role)
[ ] Write abuse cases, e.g. "As an attacker, I change the price in the cart request", with how the app stops each one
[ ] Classify data: passwords, emails, addresses and orders as sensitive, with how each is protected
[ ] Compliance note: Rwanda data protection law (Law No. 058/2021) and PCI DSS, explaining that sandbox mode stores no real card data
Evidence: docs/security-requirements.md
2. Design
Plan the defences before writing code.
[ ] Draw a data-flow diagram: browser → server → database → payment sandbox, with trust boundaries marked
[ ] Threat model with STRIDE (Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege): list threats for each part of the diagram
[ ] Record security architecture decisions: HTTPS only, server-side sessions, role-based access, least-privilege database user
[ ] Map SecureShop to the OWASP Top 10: one row per risk with how the app handles it
Evidence: docs/threat-model.md and the data-flow diagram image
3. Implementation
Build the controls into the code.
Authentication
[ ] Passwords hashed with bcrypt or argon2; strong password rules enforced
[ ] Rate limiting and account lockout on login (e.g. express-rate-limit)
[ ] Two-factor authentication (TOTP authenticator app)
[ ] Password reset with a random, one-time token that expires in 30 minutes
Sessions
[ ] Cookies set HttpOnly, Secure and SameSite
[ ] New session ID issued after login; idle timeout with logout message
Authorization
[ ] Role-based access control (customer / admin) checked on the server for every route
[ ] Users can only see their own orders (no IDOR by changing an ID in the URL)
Input and output
[ ] All input validated on the server with a schema library (zod or joi)
[ ] Parameterised database queries only, no string-built SQL
[ ] Output escaped in views to prevent XSS
[ ] CSRF tokens on every form
[ ] Prices and totals calculated on the server, never trusted from the browser
Files and secrets
[ ] Uploads: images only, real file type checked, size limit, random file names, stored outside public/
[ ] Secrets only in .env; .env listed in .gitignore
HTTP and errors
[ ] Security headers with Helmet: CSP, HSTS, X-Frame-Options, X-Content-Type-Options
[ ] HTTP → HTTPS redirect (already present)
[ ] Generic error pages; no stack traces shown to users
Evidence: code references (file and line) for each control
4. Testing
Prove each control works, and save the reports.
[ ] Security unit tests in tests/: non-admin gets 403 on /admin; 6th failed login is blocked; SQL injection and XSS inputs are rejected; a user cannot open another user's order
[ ] SAST (code scanning): eslint-plugin-security or Semgrep
[ ] Dependency scanning: npm audit (or Snyk), with all high/critical issues fixed
[ ] Secret scanning: Gitleaks finds no keys or passwords in the code
[ ] DAST: OWASP ZAP scan against https://localhost:3443, report saved before and after fixes
[ ] Manual penetration test checklist based on the OWASP Web Security Testing Guide
Evidence: test output screenshots and scan reports in docs/reports/
5. Deployment
Release only builds that pass every security check.
[ ] CI pipeline (e.g. GitHub Actions) runs tests, npm audit, Semgrep and Gitleaks on every push, and blocks the merge if any fail
[ ] Separate development and production config: debug off in production, real certificate instead of self-signed
[ ] Reproducible installs with npm ci and the lock file
[ ] Hardening checklist: app runs without admin rights, unused ports closed, database not publicly reachable
Evidence: CI workflow file and a screenshot of a passing (and a blocked) run
6. Maintenance
Keep SecureShop secure after release.
[ ] Audit logging to logs/: logins, failed logins, lockouts, admin changes, orders; no passwords or tokens in logs
[ ] Admin page showing security logs and alerts (e.g. many failed logins from one IP)
[ ] Dependency updates with Dependabot or a scheduled npm audit
[ ] Incident response plan: who does what if there is a breach
[ ] SECURITY.md explaining how to report a vulnerability
Evidence: sample log file, admin log page screenshot, docs/incident-response.md
Traceability table
One row per requirement links all phases together; the first rows are examples to copy.
Requirement
Threat (STRIDE)
Control
Test
Evidence
Accounts lock after 5 failed logins
Spoofing: password guessing
Rate limiting and lockout on /login
Unit test: 6th attempt blocked
Test output screenshot
Only admins manage products
Elevation of privilege
Server-side role check on /admin routes
Unit test: customer gets 403
Test output screenshot
Prices cannot be changed by users
Tampering: edited cart request
Totals calculated on the server
Manual test with ZAP
ZAP request/response screenshot
Users see only their own orders
Information disclosure: IDOR
Ownership check on order routes
Unit test: other user's order returns 403/404
Test output screenshot
Security events are recorded
Repudiation
Audit log in logs/
Check log after failed login
Sample log lines




