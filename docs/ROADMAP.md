# Roadmap and tasks

Updated December 28, 2026. Effort is an estimate for one experienced developer. No dates are promised to customers.

| # | Priority | Task | Who | Effort | Done when |
|---|---|---|---|---|---|
| 0 | P0 | Outside check of AUDIT-FIXES.md | Reviewer | | Written result |
| 0 | P0 | Then release 4.0: see READINESS.md and DEPLOYMENT.md | Founder, DevOps | 1 day | The checklist is ticked |
| 1 | P1 | Real parsing for Java, JavaScript and Go | Security engineer | 15 days | Better first-try results on a new outside test set |
| 2 | P1 | Label 200 findings from real open projects for RSA and elliptic curves | Security engineer | 5 days | Published figures that others can repeat |
| 3 | P1 | Row-level security in PostgreSQL | Backend | Done | A query without an organization returns nothing: `test_isolation.py` |
| 4 | P2 | Sign-in with a secure cookie in place of browser storage | Full-stack | Done | `test_sessions.py` |
| 5 | P2 | Scans in a background queue | Backend | 5 days | A large repository finishes, and progress is shown |
| 6 | P2 | GitHub Action or app that comments on pull requests | Full-stack | 5 days | It works on a test repository |
| 7 | P2 | Single sign-on (OIDC) | Full-stack | 8 days | A customer asked for it; works with one provider |
| 8 | P2 | Organization billing | Full-stack | 8 days | Tested in Stripe's test mode |
| 9 | P2 | Load test and error tracking | DevOps | 3 days | Known limits are written down |
| 10 | P3 | Certificate and SSH key inventory from uploads | Security engineer | 6 days | Expiry and key type are shown |
| 11 | P3 | Screen-reader test with a real user | Designer | 2 days | Problems are fixed |

Academy work is in its own repository.
