# Security Policy

SecureShop is a small e-commerce web application built to demonstrate security in every phase of
the software development life cycle. We take reports about its security seriously and are grateful
to anyone who helps us find problems.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | ✅ |
| Older | ❌ |

## Reporting a vulnerability

**Please do not report security problems in public issues, pull requests or chat channels.**

Send your report to:

- **Email:** *[security contact address — to be filled in]*

> *Note for the maintainers:* no security contact exists in this project yet, so this is a
> placeholder. Use an address that more than one team member can read, and keep it the same as the
> Communications and Data Protection Lead in [docs/incident-response.md](docs/incident-response.md).
> If the project is hosted on GitHub, you can also turn on *private vulnerability reporting* in the
> repository settings and mention it here.

Please include:

- what the problem is and where (page, URL or file),
- steps to reproduce it, or a proof of concept,
- what an attacker could do with it,
- your name or handle if you would like to be credited.

## What happens next

| Step | Target time |
|---|---|
| We confirm we received your report | Within 3 business days |
| We tell you whether we can reproduce it, and how serious we think it is | Within 10 business days |
| We fix it | Critical and High: as fast as possible, aiming for 30 days. Others: in the next planned release. |
| We tell you it is fixed and credit you (if you wish) | When the fix is released |

These times are targets for a small team, not guarantees. We will keep you updated if something
takes longer.

## Scope

**In scope:** the SecureShop application code in this repository, including the routes, templates,
security middleware, setup and backup scripts, run on your own machine (`https://localhost:3443`).

**Out of scope:**

- the simulated sandbox payment gateway's behaviour with test cards (it is intentionally fake),
- the browser warning caused by the self-signed development certificate,
- findings that need physical access to the server, or an already compromised administrator account,
- denial-of-service tests, spam and social engineering,
- vulnerabilities in third-party packages that are not reachable from SecureShop (please report those to the package maintainers),
- missing best practices with no demonstrable impact.

Known limitations are already listed in the [README](README.md#7-known-limitations-be-honest-about-these-in-the-report)
and the [threat model](docs/threat-model.md#3-summary-of-residual-risks); there is no need to report those.

## Rules for testing

- Test only against **your own local copy** of SecureShop, never against an instance run by someone else.
- Do not access, change or delete data that is not yours.
- Never use real card numbers. Use the test cards from the README.
- Give us a reasonable time to fix the problem before you publish anything.

If you follow these rules in good faith, we will not take action against you for your research.

## Related documents

- [Security requirements](docs/security-requirements.md)
- [Threat model](docs/threat-model.md)
- [Incident response plan](docs/incident-response.md)
