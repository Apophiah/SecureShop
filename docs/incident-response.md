# SecureShop: Incident Response Plan

| | |
|---|---|
| SDLC phase | 6. Maintenance |
| Last updated | 26 November 2026 |
| Review | After every incident, and at least once a year |
| Related documents | [SECURITY.md](../SECURITY.md), [threat-model.md](threat-model.md), [security-requirements.md](security-requirements.md) |

This plan says **who does what** when a security incident happens or is suspected. It uses the tools
SecureShop already has: the audit log, `logs/app.log`, `npm run backup`, `npm run verify-audit-log`
and the session and lockout mechanisms.

> **To fill in before use.** The names and contact details below are placeholders. I did not know
> who is on the team, so I have not guessed. Each role must have a named person and a backup person.

---

## 1. Roles

| Role | Responsibilities | Person | Backup |
|---|---|---|---|
| **Incident Lead** | Declares the incident and its severity, makes decisions, keeps the timeline, calls the others in, closes the incident. | *[name, phone]* | *[name, phone]* |
| **Technical Lead** | Investigates logs and the database, contains the attack, fixes the cause, restores service. | *[name, phone]* | *[name, phone]* |
| **Communications and Data Protection Lead** | Decides whether personal data was affected; notifies the NCSA and affected customers; writes any public statement; handles reports from outside researchers ([SECURITY.md](../SECURITY.md)). | *[name, phone]* | *[name, phone]* |
| **Payment Provider Contact** | Only needed once a real payment provider replaces the sandbox. Contacts the provider about suspicious payments. | *[provider support contact]* | |

In a small team, one person can hold more than one role. The Incident Lead and Technical Lead should
be different people for High and Critical incidents, so someone keeps track while someone else works.

## 2. Severity levels

| Severity | Examples | Respond within | Who is involved |
|---|---|---|---|
| **Critical** | Database or backups stolen; admin account taken over; customer personal data exposed; audit chain check **FAILED**; code running on the server. | Immediately | All roles |
| **High** | One customer account taken over; a working exploit reported; secrets (`.env`, TLS key) exposed; critical vulnerability in a dependency that is reachable. | Within 4 hours | Incident Lead, Technical Lead, Communications if personal data may be involved |
| **Medium** | Ongoing password-guessing attack; many `access_denied` or `csrf_rejected` events from one source; a non-critical vulnerability reported. | Within 1 business day | Technical Lead |
| **Low** | Single failed attacks; scans; a minor hardening issue. | Within 1 week | Technical Lead |

These response times are a proposal for the project, not taken from any regulation.

---

## 3. Phases

### 3.1 Preparation (before anything happens)

- [ ] Fill in the roles table above, and keep a printed or offline copy.
- [ ] Schedule `npm run backup` daily, keep copies **off the server**, and test a restore with `npm run backup -- --verify backups/<file>.db` at least monthly.
- [ ] Copy the latest audit chain hash off the server regularly (see T-47 in the threat model), so a fully rebuilt chain can be detected.
- [ ] Check the **Security alerts** box on the admin dashboard daily (alerts are not emailed).
- [ ] Keep `npm run audit` clean; apply security updates at least monthly.
- [ ] Know how to reach the NCSA (the Rwandan data protection authority). *[add the current reporting contact here]*

### 3.2 Detection: what to watch

The **Security alerts** box on the admin dashboard and audit page flags the most common signs
automatically: 5+ failed logins or blocked requests from one IP in 15 minutes, and any lockout,
forged payment result or rejected upload in the last 24 hours. Alerts appear only when an admin
opens the panel, so someone must check it daily.

SecureShop records these audit events. Look at them on **Admin → Audit log**, or query the
`audit_log` table.

| Signal | Event(s) or source | What it may mean |
|---|---|---|
| Many failed logins from one IP or against many accounts | `login_failed`, `rate_limited`, `account_locked` | Password guessing or credential stuffing |
| Login from an unusual IP right after many failures | `login_success` after `login_failed` | Successful account takeover |
| Customers trying other people's orders or admin pages | `access_denied` | IDOR probing or privilege escalation attempts |
| Many blocked forms | `csrf_rejected` | CSRF attack, or a broken page |
| Forged payment results | `payment_signature_invalid` | Someone tampering with payments |
| Rejected uploads | `upload_rejected` | Attempted web shell upload, so an admin account may be compromised |
| Unexpected admin changes (prices, products, order statuses) | `product_updated`, `product_removed`, `order_status_changed` | Admin account misused |
| Unexpected password resets or changes | `password_reset_requested`, `password_reset_completed`, `password_changed` | Account takeover |
| **Audit integrity check FAILED** | Admin audit page; `npm run verify-audit-log` | Someone has edited or deleted audit rows. Treat as **Critical**. |
| Unusual errors | `logs/app.log` (search by the reference id a user reports) | Probing, or a bug being exploited |
| External report | Email to the security contact ([SECURITY.md](../SECURITY.md)) | A researcher or customer found something |

Useful queries (run with the `sqlite3` command-line tool or DB Browser for SQLite on
`data/secureshop.db`; times are in milliseconds since 1970):

```sql
-- Failed logins per IP in the last hour
SELECT ip, COUNT(*) AS failures
FROM audit_log
WHERE event = 'login_failed' AND ts > (strftime('%s','now') - 3600) * 1000
GROUP BY ip ORDER BY failures DESC;

-- Everything one user did, newest first
SELECT id, datetime(ts / 1000, 'unixepoch') AS time, event, ip, details
FROM audit_log WHERE user_id = ? ORDER BY id DESC;

-- All admin changes in the last 7 days
SELECT datetime(ts / 1000, 'unixepoch') AS time, user_id, event, details
FROM audit_log
WHERE event IN ('product_created','product_updated','product_removed','product_restored','order_status_changed')
  AND ts > (strftime('%s','now') - 7 * 86400) * 1000
ORDER BY ts DESC;
```

### 3.3 Triage (first 30 minutes)

1. **Write down** the time, who noticed, and what they saw. Start a timeline and add to it throughout.
2. The Incident Lead **sets a severity** (section 2) and calls in the right people.
3. **Preserve evidence before changing anything:**
   - `npm run backup` (copies the database, including the audit log, safely while running).
   - Copy `logs/` (both `app.log` and `outbox.log`) to a safe place.
   - Run `npm run verify-audit-log` and save the output.
   - Record the file hashes and modification times of `src/`, `views/`, `public/` and `.env`, in case code was changed.
4. Decide whether personal data **may** be involved. If yes, involve the Communications and Data Protection Lead now: the 48-hour NCSA deadline runs from the moment of becoming aware of the breach (section 4).

### 3.4 Containment

Pick the actions that fit. They are listed from smallest to largest impact.

| Situation | Action | How |
|---|---|---|
| One account is compromised | Log that user out everywhere and stop logins | Set `password_changed_at` to now (`loadUser` then ends all their sessions) and `locked_until` to a future time: `UPDATE users SET password_changed_at = (strftime('%s','now')*1000), locked_until = (strftime('%s','now')*1000) + 86400000 WHERE email = '...';` Then tell the user to reset their password. |
| Admin account compromised | As above, **and** review every admin change since the suspected time (query in 3.2) | Undo unwanted price or product changes through the admin panel so they are audited |
| One attacking IP | Block it | At the firewall or reverse proxy. The app has no IP block list. |
| Many sessions may be stolen | Log **everyone** out | Stop the app, `DELETE FROM app_sessions;`, restart. Or change `SESSION_SECRET` in `.env` and restart. |
| `.env` exposed | Rotate both secrets | Generate new `SESSION_SECRET` and `PAYMENT_SECRET` (48 random bytes each), restart. This logs everyone out and cancels payments in progress. It also changes the `emailFingerprint` values in new audit entries, so attempts before and after the rotation can no longer be linked by fingerprint; note the rotation time in the timeline. |
| TLS private key exposed | Replace the certificate | New key and certificate; revoke the old certificate with the issuer (production) |
| Server or code compromised | Take the shop offline | Stop the app (and the HTTP listener). Do **not** wipe the server until evidence is preserved. |
| Vulnerable dependency being exploited | Patch or remove the feature | Update the package, `npm test`, `npm run audit`, redeploy |

### 3.5 Eradication

- Find and fix the **root cause** (the bug, the weak password, the leaked secret, the vulnerable package).
- Add an automated test in [tests/security.test.js](../tests/security.test.js) that fails without the fix.
- Check that no other account, route or server shows the same problem.
- If code on the server was changed, redeploy from a known-good copy rather than editing the live files.

### 3.6 Recovery

1. If data was damaged, restore from the latest **good** backup: check it first with `npm run backup -- --verify backups/<file>.db`.
2. Run `npm test` and `npm run audit` on what is about to be deployed.
3. Bring the shop back online and watch the audit log closely for at least 48 hours.
4. Confirm `npm run verify-audit-log` passes. If the chain was broken during the incident, keep the broken copy as evidence and note in the report which entries were affected.

### 3.7 Lessons learned (within 2 weeks)

Hold a short, blame-free review and write a report containing:

- the timeline,
- the root cause,
- what personal data was affected, and for how many people,
- what worked and what did not in this plan,
- actions with owners and dates (new tests, new monitoring, changes to this plan, the threat model or the security requirements).

Store the report in `docs/incidents/` *(this folder does not exist yet)*.

---

## 4. Notification

Notification duties come from Rwanda's **Law No. 058/2021 relating to the protection of personal
data and privacy**, Article 43.

| Who | When | What |
|---|---|---|
| **NCSA** (National Cyber Security Authority, the supervisory authority) | **Within 48 hours** of becoming aware of a personal data breach | First notification: nature of the breach, data and people affected, likely consequences, measures taken, contact person |
| **NCSA**, follow-up | **Detailed report within 72 hours** | Full account of the breach, its cause, its effects and the measures taken. Use the incident timeline from section 3.3. |
| **Affected customers** | Without undue delay once it is known who is affected, especially if there is a high risk to them | What happened, what data, what SecureShop has done, what they should do (for example change their password) |
| **Payment provider** | Immediately, once a real provider is used, if payments or payment configuration may be affected | Payment references and times involved |
| **Person who reported it** | When the issue is confirmed, and again when it is fixed | Status; credit if they want it ([SECURITY.md](../SECURITY.md)) |

What **counts as a personal data breach** for SecureShop: any unauthorised access to, copying,
change or loss of the `users`, `orders`, `order_items` or `audit_log` tables, backups, or
`logs/`, since these hold names, emails, delivery addresses and IP addresses
([data classification](security-requirements.md#3-data-classification)).

Because no card data is stored, a SecureShop breach should not expose card numbers. If a real
payment provider is later added, follow that provider's incident rules as well.

---

## 5. Short playbooks

**Password-guessing attack (Medium).** Confirm with the "failed logins per IP" query. Lockout and
rate limits are already working; block the IP at the firewall if it continues. Check for any
`login_success` from the same IP. If found, treat that account as compromised.

**Customer account takeover (High).** Log out and lock the account (3.4). Check their orders,
address changes and password events. Contact the customer through their registered email. Check
for the same IP on other accounts.

**Admin account takeover (Critical).** Log out and lock the admin. Review all admin events since
the last known-good time. Look for `upload_rejected` and for new images in `uploads/`. Restore
prices and products. Since admins use two-factor authentication, a takeover means the attacker
also had the second factor: check for `mfa_recovery_code_used`, `mfa_enrolled` and `mfa_reset_by_script`
events. Run `npm run reset-2fa -- <email>` so the real admin enrols a new authenticator (after
confirming their identity in person). Note that rotating `SESSION_SECRET` makes **every** admin's
stored 2FA secret unreadable, so all admins then need `reset-2fa` too.

**Admin lost their phone (Low).** They log in with one of their recovery codes. If they have none
left, confirm their identity in person, then run `npm run reset-2fa -- <email>` on the server; they
set up 2FA again at their next login. The reset is audited and raises an alert.

**Audit integrity check FAILED (Critical).** Do not "fix" the log. Back up the database and copy it
away as evidence. Compare with the last good backup and any off-server copy of the chain hash to
find what changed. Treat it as a possible insider or server compromise.

**Secrets or TLS key leaked (High).** Rotate as in 3.4. Find where the leak came from (a shared zip,
a commit, a screenshot) and remove it. Run Gitleaks over the project once it is set up.

**Vulnerability reported (severity depends).** Acknowledge as described in [SECURITY.md](../SECURITY.md).
Reproduce it, rate it, fix it with a test, and tell the reporter.
