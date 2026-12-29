# Feature status and roadmap

Updated December 29, 2026. "Working" means built and covered by automatic tests. Effort is an estimate for one experienced developer. No dates are promised to customers.

## What the website offers, checked against the code

| Area | Feature | Status | What is missing |
|---|---|---|---|
| Scanning | Code in 8 languages, dependencies, TLS, CBOM export | Working | Go, Rust, C and C++ use simple text rules, so more is missed |
| Scanning | Private repositories | Partly | Works with a token for one scan. No scheduled checks |
| Inventory | Algorithms, assets with proof of control, scheduled checks, alerts | Working | No keys from cloud services or hardware |
| Reporting | Scan report, comparison, risk report, CSV, and PDF by printing | Working | No scheduled report by e-mail |
| Migration | Plan, owners, dates, accepted risks with a review date | Working | No link to Jira or other tools |
| Accounts | Password, Google, two-step sign-in, sessions | Working | Google sign-in was not tried against the live Firebase project |
| Accounts | Company single sign-on | Missing | |
| Organization | Five roles, invitations, API keys, separate data, audit log with export | Working | One organization for each person |
| Support | Requests and answers in the dashboard | Working | No promised reply time |
| Subscription | Usage, limits, Team plan through Stripe | Partly | Tested with a stand-in, not with Stripe itself. No price is set |
| E-mail | Confirmation, reset, alerts, support | Partly | Zoho is not set up, so nothing is sent |
| Operations | Status page | Partly | Shows only the present. No uptime history |
| Integrations | API and an example for CI | Working | No ready-made GitHub action |
| Academy | Separate product | Missing here | The page says it is not open |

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
| 9 | P2 | GitHub action that comments on pull requests | Developer | 5 days | It works on a test repository |
| 10 | P2 | Single sign-on (OIDC) | Developer | 8 days | Works with one provider |
| 11 | P2 | Scans in a background queue, and scheduled checks of private repositories | Developer | 8 days | A large repository finishes, and progress is shown |
| 12 | P2 | Error tracking and uptime history | Developer | 3 days | The status page shows real history |
| 13 | P2 | Label 200 findings from real open projects | Security engineer | 5 days | Published figures that others can repeat |
| 14 | P3 | Jira and Slack | Developer | 6 days | A customer asked for it |
| 15 | P3 | Certificate and SSH key inventory from uploads | Security engineer | 6 days | Expiry and key type are shown |
| 16 | P3 | Screen-reader test with a real user | Designer | 2 days | Problems are fixed |

Academy work is in its own repository.
