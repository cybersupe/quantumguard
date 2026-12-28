# Readiness for release: 4.0.0

December 28, 2026. **Verdict: waiting for independent verification of the fixes in AUDIT-FIXES.md. Do not release before that. It is not ready for paying customers.**

## Test evidence

Run on December 28, 2026 on branch `v4/audit-fixes`, on a Linux test machine with PostgreSQL 16.

| Check | Result |
|---|---|
| Backend: unit, integration, security, tenant separation | 221 passed, none skipped |
| Frontend unit tests | 7 passed |
| Browser: 27 pages at three sizes, WCAG A and AA rules by axe, all internal links, full sign-up-to-delete journey | 193 checks, 0 problems |
| Regression tests run against the audited code | The first 24 all failed there, as they should |
| Known vulnerabilities in dependencies (pip-audit, npm audit) | 0 and 0 |
| Upgrade of a 3.0.0 database, return to 3.0.0 | Both worked |
| Backup and restore, compared by row counts | Matched |
| Database that drops idle connections | The next request succeeds |
| Detection on others' test data, first try | Semgrep set: 64% found, 90% of reports right. OWASP Java set: 75% and 88%. See ACCURACY.md |

Automatic accessibility checks find only part of the problems. Nobody has tested with a screen reader yet.

## Not tested, because it needs live accounts

- Sending through Zoho. The code follows Zoho's documentation, and tests use a stand-in
- Google sign-in against the live Firebase project. Tests use signed stand-in tokens
- Payments. They are switched off
- Many people at once. No load test was run
- The Docker image was not built on the test machine. The automatic checks on GitHub build it

## Must happen before the release

Without Zoho, only people who sign in with Google can use organizations, because nobody else can confirm an address. Google sign-in needs `FIREBASE_PROJECT_ID`. With neither, organizations cannot be used.

| | Who |
|---|---|
| Independent verification of the audit fixes | Outside reviewer |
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
| Check Stripe for old subscriptions; build and test organization billing | Founder, developer |
| Incident contact, reply times and a status page | Founder |

## Known issues

| | Effect | What to do |
|---|---|---|
| Free server sleeps | First visit takes about a minute | Paid server, or accept in beta |
| Other languages than Python use text rules | Wrong and missed findings | Confidence levels; roadmap 1 |
| 36% of the Semgrep set was missed on the first try | A clean report is not proof | Said on every report |
| Tenant separation is in the application, not also in the database | One bug could be enough to leak | Tests on each route; roadmap 3 |
| Limits are per server process without Redis | Limits double with two processes | Set `RATE_LIMIT_STORAGE_URI` |
| The sign-in token is kept in browser storage | A script attack could read it | Strict CSP; roadmap 4 |
| A lost phone and lost recovery codes need manual help | Slow for the user | Check identity, then clear `totp_enabled_at`, `totp_secret` and `mfa_password_hash` together, moving that hash back to `hashed_password` |
| No single sign-on | Larger firms may require it | Roadmap 7 |
| Scans run inside the web request | Very large repositories time out | Size limits; roadmap 5 |
