# Roadmap and tasks

Effort is for one experienced developer and is an estimate. No dates are promised.

| # | Priority | Task | Who | Depends on | Effort | Done when |
|---|---|---|---|---|---|---|
| 1 | P0 | Back up the database and choose where it lives after January | Founder, DevOps | Decision on cost | 1 day | A restore has been tested |
| 2 | P0 | Check and deploy Firestore rules | Security engineer | Firebase access | 1 day | A test user cannot change their plan or read others' scans |
| 3 | P1 | Email verification and password reset | Full-stack | Email provider | 4 days | Unverified people cannot join an organization; tests pass |
| 4 | P1 | Send reports from the server, remove EmailJS | Full-stack | 3 | 1 day | No email key in the browser |
| 5 | P1 | Store results; compare two scans | Full-stack | 1, retention decision | 6 days | New, fixed and unchanged findings are shown |
| 6 | P1 | Independent accuracy test on real projects | Security engineer | | 5 days | 200 labelled findings; figures can be repeated |
| 7 | P1 | Move the frontend to Vite and split App.js | Full-stack | | 5 days | No production audit findings; same tests pass |
| 8 | P2 | New design: identity, components, website, app | Designer, full-stack | 7 | 15 days | Approved design; WCAG AA contrast; phone, tablet, desktop |
| 9 | P2 | Screens for API keys, audit log, team, settings | Full-stack | 8 | 6 days | Everything the API offers has a screen |
| 10 | P2 | Assets and permission to scan | Full-stack, legal | 5 | 6 days | Domains are verified before scheduled scans |
| 11 | P2 | Google users in organizations | Full-stack | 2 | 4 days | One account system |
| 12 | P2 | Two-step sign-in, secure session cookie | Security engineer | 3 | 4 days | Tests pass |
| 13 | P2 | Staging environment and error tracking | DevOps | | 2 days | Changes are tried on staging first |
| 14 | P2 | Better parsing for Java and JavaScript | Security engineer | 6 | 10 days | Measured gain on task 6 |
| 15 | P3 | Certificate and scheduled monitoring, alerts | Full-stack | 10, 3 | 8 days | An alert is sent when a result changes |
| 16 | P3 | GitHub app or action | Full-stack | 9 | 5 days | A pull request shows results |
| 17 | P3 | Pilot pack: one-page overview, offer, onboarding | Business associate | 8 | 4 days | Used with one real prospect |
| 18 | P3 | Academy phase 1, in its own repository | Full-stack, coordinator | Course list | 15 days | Register, enrol, learn, with separate student data |
| 19 | P4 | Single sign-on, self-hosted package | Full-stack | A customer asks | 10 days | Works with one identity provider |

QA engineer: write browser tests for sign-up, scan, export and roles alongside tasks 3 to 11.
