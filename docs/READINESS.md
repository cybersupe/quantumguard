# Readiness for release: 4.0.0

December 28, 2026. **Verdict: waiting for independent verification of the fixes in AUDIT-FIXES.md. Do not release before that. It is not ready for paying customers.**

## Enterprise evidence: branch `v4/enterprise`, December 31, 2026

| Check | Result |
|---|---|
| Service: unit, integration, security, tenant separation, real collector in the lab, real mTLS gateway | 453 passed |
| Site unit tests | 19 passed |
| Browser: the corporate product with a real collector and the lab | 65 checks, 0 problems |
| Browser: every page and journey | 220 checks, 0 problems |
| Browser: Back, Forward, Refresh | 227 checks, 0 problems |
| Browser: every control pressed | 339 checks, 162 controls, 0 problems |
| Browser: support, risks, plan | 35 checks, 0 problems |
| Browser: two domains, e-mail, company sign-in | 29 checks, 0 problems |
| Lab truth, Linux and Windows (Wine) builds | 26 of 26 results right on each |
| Fuzzing of the four parsers that read answers and key files | One crash found and repaired, then none in 40 to 90 seconds each |
| Browser: Back, Forward, Refresh on Cloudflare's own local server | 227 checks, 0 problems |
| Moving the database and going back, `tests/move_database.sh` | 18 checks, 0 problems. Also rehearsed with the real version 3 server |
| Real Windows, on GitHub's machine: build, install, find a certificate, run as LOCAL SERVICE, remove | Passed |

GitHub runs these checks too, except the browser test of the corporate product. Its first runs found three mistakes in the build and the tests, and they are repaired: checksums written on Windows, a variable lost under `sudo`, and a lab server that followed the system's defaults.

Not tested: a customer's Windows domain, real AWS, Azure or Google Cloud, Entra ID, Okta, Splunk, Sentinel, ServiceNow, Jira, a real company network, the real Render, Neon and Cloudflare accounts.

## Newer evidence: branch `v4/platform-ready`, December 29, 2026

| Check | Result |
|---|---|
| Backend: unit, integration, security, tenant separation | 429 passed |
| Site unit tests | 16 passed |
| Browser: every page and the full journey | 220 checks, 0 problems |
| Browser: Back, Forward, Refresh | 227 checks, 0 problems |
| Browser: every control pressed | 335 checks, 160 controls, 0 problems |
| Browser: support, risks, plan | 35 checks, 0 problems |
| Browser: two domains at once, e-mail through a real local mail server, company sign-in with a local OpenID Connect server | 29 checks, 0 problems |
| Academy, in its own repository | 32 passed |

Not tested: Zoho itself, delivery to Gmail or Outlook, Microsoft Entra ID, Okta, Google Workspace, the live Firebase project, Stripe, and the GitHub action on GitHub.

## Earlier evidence

Run on December 28, 2026 on branch `v4/audit-fixes`, on a Linux test machine with PostgreSQL 16.

| Check | Result |
|---|---|
| Backend: unit, integration, security, tenant separation | 364 passed, none skipped |
| Frontend unit tests | 8 passed |
| Browser: 27 pages at three sizes, WCAG A and AA rules by axe, all internal links, full sign-up-to-delete journey | 199 checks, 0 problems, under the real security policy |
| Regression tests run against the audited code | The first 24 all failed there, as they should. The 14 probes for QG-06 to QG-10 all show the weakness there, and none here |
| Test coverage | 81% of lines and branches |
| Credentials in 399 commits | None that is real and still valid |
| Load, one processor core | 60 people reading at once: 127 answers a second, no errors. Scans beyond two at once are asked to wait |
| Known vulnerabilities in dependencies (pip-audit, npm audit) | 0 and 0 |
| Upgrade of a 3.0.0 database, return to 3.0.0 | Both worked |
| Backup and restore, compared by the contents of every table | Matched. A damaged file is refused |
| Database that drops idle connections | The next request succeeds |
| Detection on others' test data, first try | Semgrep set: 64% found, 90% of reports right. OWASP Java set: 75% and 88%. See ACCURACY.md |

Automatic accessibility checks find only part of the problems. Nobody has tested with a screen reader yet.

## Not tested, because it needs live accounts

- Sending through Zoho. The code follows Zoho's documentation, and tests use a stand-in
- Google sign-in against the live Firebase project. Tests use signed stand-in tokens
- Payments. They are switched off
- Load on Render itself, whose free server is much slower than the test machine
- The Docker image was not built on the test machine. The automatic checks on GitHub build it

## Must happen before the release

Without Zoho, only people who sign in with Google can use organizations, because nobody else can confirm an address. Google sign-in needs `FIREBASE_PROJECT_ID`. With neither, organizations cannot be used.

| | Who |
|---|---|
| Independent verification of the audit fixes | Outside reviewer |
| `api.quantumguard.site` set up on Render and in DNS. Without it nobody can sign in | Founder |
| Backup of the live database, restored once | Founder |
| Decision about the database after January 27, 2027 | Founder |
| Zoho, Firebase and administrator settings (DEPLOYMENT.md) | Founder |
| Push the branches and get green checks on GitHub | Founder |
| Close the old EmailJS template or account: its key is public in Git history and in the live 3.0.0 site | Founder, after the release |

## Must happen before the first paying customer

| | Who |
|---|---|
| Lawyer reviews privacy policy, terms, permission to scan, AGPL and contributor rights | Lawyer |
| Paid hosting: no sleeping server, database with backups | Founder |
| Outside penetration test | Outside firm |
| Check Stripe for old subscriptions; try the built organization billing in Stripe's test mode | Founder, developer |
| Incident contact, reply times and a status page; practise INCIDENT-RESPONSE.md once | Founder |

## Known issues

| | Effect | What to do |
|---|---|---|
| Free server sleeps | First visit takes about a minute | Paid server, or accept in beta |
| Go, Rust, C and C++ use text rules line by line | Wrong and missed findings | Confidence levels; roadmap 8 |
| 36% of the Semgrep set was missed on the first try | A clean report is not proof | Said on every report |
| A lost phone and lost recovery codes need manual help | Slow for the user | Check identity, then clear `totp_enabled_at`, `totp_secret` and `mfa_password_hash` together, moving that hash back to `hashed_password` |
| Company sign-in was tried only with a test provider. No SAML or SCIM | A customer's provider may need a change | Roadmap 10 |
| Scans run inside the web request | Very large repositories time out | Size limits; roadmap 11 |
