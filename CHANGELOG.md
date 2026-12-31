# Changelog

## 4.0.0 (not released)

### Added
- E-mail confirmation, password reset, two-step sign-in, account settings, data download and account deletion.
- One account system: Google sign-in now creates a normal account that can join organizations.
- Saved scan reports, comparison of two scans, and an inventory of all cryptography, good and bad.
- Assets with proof of control, daily or weekly checks, and alerts in the app and by e-mail.
- A migration plan with owners, dates and progress taken from the newest scan.
- Screens for team, API keys and the security log. An administration area for the people who run the service.
- A demo organization filled by real scans of the sample projects in `examples/`.
- Contact and demo requests are stored, and sent to sales when e-mail is set up.
- Browser tests of 27 pages at three sizes, with accessibility checks.
- `ops/backup.sh`, which makes a backup and proves that it can be restored.
- Support requests in the dashboard, with answers from the people who run QuantumGuard. They stay private unless shared with the organization's owner and admins.
- A risk report for the organization, to print or download.
- Accepting a risk needs an owner or admin, a reason and a review date. An alert comes when the date passes.
- Plan and usage for each organization, and buying a Team plan through Stripe. Off until a price is set.
- The audit log can be filtered and downloaded. A status page checks the service from the visitor's browser.

- **QuantumGuard Enterprise**: a collector for Linux, Windows and Docker that finds TLS, SSH, certificates, libraries, settings and cloud keys inside a company network. See docs/ENTERPRISE.md.
- Network overview, cryptographic inventory, certificates, repair plan, evidence for standards, executive report and a CBOM of the network.
- Splunk, Microsoft Sentinel, webhook, Jira, ServiceNow and GitHub.
- A lab of real servers with known settings, for tests and demonstrations.
- Company sign-in with OpenID Connect. The owner proves the e-mail domain, and can require it for everyone else.
- Security messages: new password, two-step sign-in, a sign-in from a new place and device, a new API key, a new owner, a used recovery code.
- The risk report by e-mail, every week or month.
- A GitHub action that marks findings in pull requests.
- Every domain, address and company name is a setting. Two domains can work at once: docs/DOMAIN-MOVE.md.

### Changed
- The brand is MANGSRI Technologies.
- New design. The first page says in one sentence what to fix now, and shows for each finding why it matters, where it is, and a typical line before and after. Tables for everything else. One top bar replaces the side menu.
- `/overview` lists where each finding is, and `/plan/from-scan/{id}?algorithm=` adds one finding to the plan.
- New website and dashboard, built with Vite. Public pages are ready-made HTML, so search engines and slow phones get them at once.
- Detection follows calls over several lines and reads algorithm names from settings files. See docs/ACCURACY.md for results on other people's test data.
- Reports are e-mailed by the server through Zoho.

### Security
- Sessions live on the server and end after one idle hour, or 24 hours. The browser holds them in a cookie that scripts cannot read. Everyone signs in again after the update.
- Google opens an existing password account only after that password was given once. Sensitive steps ask again who you are.
- The database itself keeps organizations apart, and counts rate limits for all servers.
- Signing keys can be changed without signing people out. Unsafe production and staging settings stop the start.
- A confirmed address is always required to create, join or invite to an organization, also when e-mail is not set up.
- Whoever leaves an organization loses its scans, and API keys they made stop working.
- Accounts with two-step sign-in cannot be opened by version 3 after a rollback.
- A confirmation link works only for the person signed in to that account.

### Fixed
- Due dates and review dates no longer show one day early in America.
- Back, Forward and Refresh return to the same place: page position, search, filters, tabs, list page and a visitor's last result.
- Going back during a scan stops it. Each tool keeps its own input.
- Unknown addresses under /app show "There is no page here". A page that cannot load says so, instead of staying blank.
- The contact form no longer thanks people when nobody is set up to read the message.
- Algorithms named through constants, aliases or wrapper functions are found in Java, Python, JavaScript and TypeScript. Calls we cannot follow are listed.
- Post-quantum TLS counts as verified only after a completed, authenticated connection that used it.
- Pages no longer fail when many people read at once. Scans are about twice as fast.
- Scans say what they did not read: large files, very long lines, unreadable files, time and file limits. Long lines are now read.
- Comparisons are exact up to 20,000 findings, and list what cannot be compared.
- The first request after a quiet period no longer fails when the database has closed its connections.
- Uptime checks ask the database at most once an hour, so a free database can sleep.

### Removed
- From the API: `quantum_safe`, `has_pqc_key_exchange` and `grade_breakdown.quantum_ready`. Use `pqc_key_exchange_status` and `pqc_handshake_verified`. The status `supported` is now `negotiated` or `capable`.
- `/auth/refresh`, and Google tokens as sessions. `JWT_EXPIRE_MINUTES` is replaced by `SESSION_IDLE_MINUTES` and `SESSION_HOURS`.
- EmailJS, whose key was in the browser, and the public form that asked job applicants for personal details.
- Team profiles that were not confirmed.
- Firestore as a place for scan history. Signed-in people can import their old history once.

### Before you update
- The API must be reachable as `api.quantumguard.site` before the new site goes live: docs/DEPLOYMENT.md.
- No step is needed for the database. An upgrade from 3.0.0 and a return to 3.0.0 were both tested on 28 December 2026.
- `REACT_APP_API_URL` is no longer read. The new name is `VITE_API_URL`, and it is only needed if the API moves.

## 3.1.0 (not released)

### Fixed
- Scan screen, analytics and demo no longer show invented data.
- Results no longer say "Quantum Safe", "COMPLIANT" or "PQC-READY". Wording follows the findings.
- Weak hashes are counted as hashes, not TLS.
- Unified score leaves out parts that were not checked.
- CSV exports cannot run scanned code as formulas.
- Agility and unified scans count towards the signed-in limit, not the anonymous one.
- Comments and docstrings are no longer reported.
- MD5, SHA-1 and SHA-256 explanations corrected. BLAKE3 is no longer offered as a NIST replacement.

### Added
- Much wider detection rules in all 8 languages, with an accuracy test on every change.
- A web address for every page, a sitemap, a preview image and security headers.
- Scan trends from the person's own history.
- Scoring rules and a CI example in the documentation page.

### Removed
- Claims for features that do not exist, the 99.9% uptime promise, placeholder employees, the EIN.
- Duplicate privacy, terms and about pages (they now lead to the in-app versions).
- Unused code: `scanner/ast_engine`, old page copies, test archives, two outdated social posts.

### Scores will change
More is found, so some repositories will score lower than before.
