# Feature status and roadmap

Updated December 29, 2026. "Working" means built and covered by automatic tests. Effort is an estimate for one experienced developer. No dates are promised to customers.

## What the website offers, checked against the code

| Area | Feature | Status | What is missing |
|---|---|---|---|
| Scanning | Code in 8 languages, dependencies, TLS, CBOM export | Working | Go, Rust, C and C++ use simple text rules, so more is missed |
| Scanning | Private repositories | Partly | Works with a token for one scan. No scheduled checks |
| Inventory | Algorithms, assets with proof of control, scheduled checks, alerts | Working | No keys from cloud services or hardware |
| Network | Collector, internal scans, inventory, certificates, evidence, executive report | Working | Windows tested with Wine only. Azure and Google Cloud not tested. See ENTERPRISE.md |
| Integrations | Splunk, Sentinel, webhook, Jira, ServiceNow, GitHub issues | Partly | Tested with stand-ins only |
| Reporting | Scan report, comparison, risk report, CSV, PDF by printing, weekly or monthly report by e-mail | Working | |
| Migration | Plan, owners, dates, accepted risks with a review date | Working | No link to Jira or other tools |
| Accounts | Password, Google, two-step sign-in, sessions | Working | Google sign-in was not tried against the live Firebase project |
| Accounts | Company single sign-on (OpenID Connect) | Working | Tested with a local provider, not with Entra ID, Okta or Google. No SAML and no automatic removal of leavers (SCIM) |
| Organization | Five roles, invitations, API keys, separate data, audit log with export | Working | One organization for each person |
| Support | Requests and answers in the dashboard | Working | No promised reply time |
| Subscription | Usage, limits, Team plan through Stripe | Partly | Tested with a stand-in, not with Stripe itself. No price is set |
| E-mail | Confirmation, reset, security messages, alerts, reports, support | Partly | Delivered to a real local mail server. Zoho is not set up, so nothing is sent yet |
| Operations | Status page | Partly | Shows only the present. No uptime history |
| Integrations | API and a GitHub action | Working | The action was run locally as GitHub runs it, not on GitHub |
| Academy | Separate product | Partly | Built and tested in its own repository, not online. No Telugu lessons |

## Order of work

| # | Priority | Task | Who | Effort | Done when |
|---|---|---|---|---|---|
| 1 | P0 | Outside check of AUDIT-FIXES.md | Reviewer | | Written result |
| 2 | P0 | Zoho, administrator and Firebase settings | Founder | 1 day | A reset e-mail arrives, and Google sign-in works on staging |
| 3 | P0 | Release 4.0: see READINESS.md and DEPLOYMENT.md | Founder, developer | 1 day | The checklist is ticked |
| 4 | P1 | Paid hosting: no sleeping server, database with backups | Founder | 1 day | READINESS.md is updated |
| 5 | P1 | Lawyer reviews terms, privacy and the AGPL question | Lawyer | | Written result |
| 6 | P1 | Buy, change and cancel a plan in Stripe's test mode. Then set a price | Founder, developer | 2 days | Every step seen in the test account |
| 7 | P1 | Outside penetration test | Outside firm | | Findings fixed |
| 8 | P1 | Real parsing for Go, then Rust, C and C++ | Security engineer | 15 days | Better first-try results on an outside test set |
| 9 | P2 | Try the GitHub action on a test repository after the release | Developer | 1 day | It marks lines in a pull request |
| 10 | P2 | Try company sign-in with real Entra ID, Okta and Google tenants | Developer | 2 days | Each one works, with written steps |
| 11 | P2 | Scans in a background queue, and scheduled checks of private repositories | Developer | 8 days | A large repository finishes, and progress is shown |
| 12 | P2 | Error tracking and uptime history | Developer | 3 days | The status page shows real history |
| 13 | P2 | Label 200 findings from real open projects | Security engineer | 5 days | Published figures that others can repeat |
| 14 | P1 | Try the collector on real Windows Server, and with real AWS, Azure and Google Cloud accounts | Developer | 3 days | COLLECTOR.md no longer lists them as untested |
| 14a | P1 | A small server for the mTLS gateway | Founder, developer | 1 day | The website shows "Mutual TLS" |
| 14b | P2 | Code signing for Windows and Linux files | Founder | | SmartScreen does not warn |
| 14c | P2 | Try each integration with the real product | Developer | 4 days | INTEGRATIONS.md is updated |
| 14e | P1 | Collectors sign with ML-DSA next to ECDSA | Developer | 4 days | The self-scan lists no known finding for collectors |
| 14d | P2 | SAML, SCIM | Developer | 10 days | A customer asked for it |
| 15 | P3 | Certificate and SSH key inventory from uploads | Security engineer | 6 days | Expiry and key type are shown |
| 16 | P3 | Screen-reader test with a real user | Designer | 2 days | Problems are fixed |

Academy work is in its own repository.
