# Fixes after the outside audit of December 28, 2026

Branch `v4/audit-fixes`. Audited code: `753f012` on `v4/platform`. **Nothing here is merged or live.**

All ten findings, QG-01 to QG-10, were confirmed by us and are fixed on this branch. "Fixed" means: a test fails on the old code and passes here. What we could not test, or chose to leave, is listed under each finding and at the end. An outside reviewer has not checked the fixes yet.

| Finding | Status | Tests |
|---|---|---|
| QG-01 E-mail confirmation | Fixed | `test_audit_findings.py` |
| QG-02 Former members | Fixed | `test_audit_findings.py` |
| QG-03 Rollback and two-step sign-in | Fixed | `test_audit_findings.py` |
| QG-04 Files skipped silently | Fixed | `test_audit_findings.py` |
| QG-05 Comparison limit | Fixed | `test_audit_findings.py` |
| QG-06 Scanner accuracy | Fixed for Java, Python, JavaScript, TypeScript. Go, Rust, C and C++ still match line by line | `test_indirect.py`, 61 tests |
| QG-07 TLS claims | Fixed | `test_tls_claims.py`, `test_scanner.py` |
| QG-08 Sign-in and sessions | Fixed. Google itself tested with a stand-in only | `test_sessions.py` |
| QG-09 Deployment settings | Fixed in code. No staging exists yet to try it on | `test_environments.py`, `truth.test.js`, `ops/check_deployment.py` |
| QG-10 Production readiness | Fixed in code. The incident plan is not practised, and scans still run inside the web request | `test_isolation.py`, `test_secret_scan.py`, `tests/load_test.py`, `ops/backup.sh` |

`tests/audit_probe.py` tries 14 weaknesses of QG-06 to QG-10 the same way on any version. On `7b25aca`, the branch before these fixes, all 14 are there. On this branch none is.

## QG-06 Scanner accuracy

**Confirmed.** `Cipher.getInstance(ALG)` with `ALG = "RSA"` was missed. On two public test sets for indirect Java we caught 52% and 43%.

**Fix.** `scanner/java_flow.py` parses the project and follows values through constants, aliases, joined and built texts, wrapper methods, constructors, fields, enums, arrays, maps, conditions and loops, across files. `scanner/script_flow.py` does so for Python, JavaScript and TypeScript, without following the order of statements. Each call is then judged by the ordinary rules, and the report shows what it works out to. RC2, IDEA and MD2 have rules now. Nothing scanned is ever run. While writing this we noticed that such a line could have carried other texts from the code, such as a key, into a saved report. Only algorithm names and numbers are written now: `test_reports_never_hold_other_texts_from_the_code`.

**What we cannot follow is listed in the report**, for example an algorithm read from a setting. Time is limited to 8 seconds for Java and 6 each for Python and scripts. If that is not enough, the report says so.

**Result.** CryptoAPI-Bench 100% caught, 81% correct. CamBench 99% and 97%. This was not a blind test: see ACCURACY.md. The older test sets give the same results as before.

## QG-07 TLS claims

**Confirmed.** A server that only answered with a HelloRetryRequest got A+ and `quantum_safe: true`.

**Fix.** There are now separate answers. *Verified:* we completed a TLS 1.3 connection, checked the certificate chain and host name, and that same connection used a post-quantum group. *Offered, not verified:* the server only asked for such a group. Only "verified" earns the higher grade. The fields `quantum_safe`, `quantum_ready` and `has_pqc_key_exchange` are gone. Each answer says that the certificate's signature is still classical. Older saved reports read "offered, not verified".

**Limit.** Verifying needs OpenSSL 3.5 on our server. Without it the best answer is "offered". `/health` says which one applies. The Docker image should have it; whether Render's own Python has it is unknown until we look.

## QG-08 Sign-in and sessions

| Point | Before | Now |
|---|---|---|
| Token in browser storage | Readable by any script | HttpOnly, Secure, SameSite=Strict cookie with the `__Host-` prefix. Other sites cannot use it: a header they may not send, and a check of the origin |
| Expiry | Renewable for ever | One hour idle, 24 hours in all, kept on the server. Signing out ends it there. A list of devices, each can be signed out |
| Google linking | Same address was enough | Tied to Google's unchanging id. An existing password account needs that password once |
| Provider revocation | Not checked | Google sign-in must be under ten minutes old, and is checked for revoked accounts if the service account is set. Google does not tell us later, so at most a 24-hour session remains. The link can be removed in Settings |
| Sensitive steps | Any session was enough | Password, and code if two-step is on, within the last ten minutes: API keys, making an admin, handing over ownership, data export, removing Google. Password change, two-step setup and deletion always need the password |
| Turning off two-step sign-in | A code was enough | Password and code. Other sessions end |
| Signing-key rotation | Broke two-step sign-in for everyone | Keys have ids, the previous one stays valid for a while, and `ops/reseal_two_step.py` moves the secrets: KEY-ROTATION.md |
| Password guessing | Counted per address | Also per account. Places the owner has used have their own count, so nobody can lock them out |

Google tokens are no longer accepted as sessions, and a plan stored in Firestore, which a browser could write, no longer counts.

**This needs one step before release:** the API must be reachable as `api.quantumguard.site`, or browsers will not send the cookie. See DEPLOYMENT.md.

## QG-09 Deployment settings

**Confirmed.** The policy named only the production API, and a preview silently used it.

**Fix.** `dashboard/vercel.mjs` builds the policy for the API of each build. `core/settings.py` refuses unsafe settings, and a database belongs to one environment. The browser tests now run under the real policy. See STAGING.md.

## QG-10 Production readiness

| Point | Now | Evidence |
|---|---|---|
| Tenant isolation in the database | Requests work as a role that sees only the signed-in person's rows and their organization's. A query that forgets its filter returns nothing extra. It guards against our mistakes, not against someone who can run any SQL they like | `test_isolation.py`, with a filter broken on purpose. Also tried on a fresh server with an account like Neon's |
| Rate limits | In PostgreSQL, so shared between servers and kept after a restart | 160 simultaneous counts, none lost |
| Resource limits | Two scans and three downloads at once. Others are asked to try again | Load test |
| Backup | Compares the contents of every table and the access rules, keeps a checksum, and can check an old file again | Changed one byte: refused. Restored copy starts |
| Secrets | Rotation guide. `ops/secret_scan.py` reads every commit | 399 commits: 8 places, all placeholders, test values or public by design, except the old API key, which the code refuses |
| Test coverage | Measured in CI, which fails under 78% | 81% of lines and branches |
| Load | One processor core, PostgreSQL beside it: 60 people reading at once, 127 answers a second, 95% under 0.7 seconds, no errors. A ZIP of 200 files takes 1.8 seconds. At most 230 MB of memory | `tests/load_test.py`. Render's free server has much less processor time, so expect far less there |
| Incident response | INCIDENT-RESPONSE.md | Not practised yet |

**Found by the load test:** requests that held one database connection while waiting for a second blocked each other. With 20 people reading at once some pages failed, and with 60 most did. Fixed. The tests now fail if a request ever does that.

# QG-01 to QG-05

Every test named here is in `tests/test_audit_findings.py`. All of the first 24 were run against `753f012` plus the connection fix that followed it, and failed there.

| # | Finding | Confirmed? | Fix | Test |
|---|---|---|---|---|
| QG-01 | E-mail confirmation was not enforced without Zoho | Yes. Someone could register another person's address and accept an invitation sent to it | `need_verified` in `services/accounts.py` never makes an exception. Creating, inviting, joining and scheduling need a proven address. Without e-mail, Google sign-in is the only way to prove one. Invitations are not even shown before that | `test_unconfirmed_address_cannot_share_data_even_without_email` |
| QG-02 | Former members could open organization scans they had run | Yes, in reports, comparison, CBOM, list, overview, inventory, export and history. They could delete them too | `scope()` in `services/scans.py`: a scan with an organization is reachable only through membership | `test_former_member_loses_organization_scans` |
| QG-03 | Going back to 3.0.0 skipped the second step | Yes. Version 3 checks only `hashed_password` | While two-step sign-in is on, the real hash moves to `mfa_password_hash` and `hashed_password` holds one that nothing matches. A database constraint enforces it. Version 3 answers "wrong password" | `test_real_version_3_refuses_a_two_step_account` starts the real version 3 code |
| QG-04 | Source files over 1 MB were skipped silently | Yes, and they were counted as scanned | Each scan reports `coverage`: files not read, why, folders left out, time and file limits. Shown in the report, CBOM, badge, plan, inventory and alerts. A partial score reads "at most" | `test_oversized_and_long_line_files_are_reported` and four more |
| QG-05 | Only 2,000 findings were stored, so comparisons were wrong | Yes | The limit is 20,000, most serious first, and reports say when it is reached. A finding counts as fixed or new only if both scans could have shown it. The rest is listed as "not compared" | `test_more_than_2000_findings_compare_exactly` and three more |

## The 13 issues we found ourselves, compared with the audit

None of the 13 repeats one of the ten. Nine widen one of them, and four stand alone. Test names are in `test_audit_findings.py` unless noted.

| # | Issue | Belongs to | Fix |
|---|---|---|---|
| 1 | Pressing the link in a confirmation e-mail confirmed an account that a stranger had made with your address | QG-01 | Works only for the person signed in to that account |
| 2 | A stranger's two-step sign-in survived when the address's owner reset the password | QG-01, QG-08 | Removed if the address was not proven before |
| 3 | API keys kept working after the person who made them was removed or lost the admin role | QG-02 | Revoked. Now also tested for someone who leaves by themselves (`test_isolation.py`) |
| 4 | Deleting an account deleted its organization's scans | Alone | They stay, without the person's name |
| 5 | Lines over 500 characters were skipped silently | QG-04 | Read in overlapping pieces up to 50,000 characters, longer ones reported |
| 6 | A file that caused an error, or a huge file in a ZIP, vanished without a word | QG-04 | Reported as not read |
| 7 | A package file that could not be read counted as "no vulnerable packages" | QG-04 | Reported as not read |
| 8 | The agility check had no size or time limit | QG-10 | Same limits as the scan |
| 9 | Old scans were deleted only if an outside timer was set up | QG-10 | Also done by the server itself |
| 10 | No alert when detection rules changed or a scheduled check was incomplete | QG-05 | Both are reported |
| 11 | The badge said "low risk" | Alone. Same kind of overclaim as QG-07 | Shows only the score, or "partial scan" |
| 12 | Our own CI gate allowed 10 critical findings and called the result "Safe to merge" | Alone | Allows no critical or high finding and no unread file, and makes no such claim |
| 13 | Test files had to be listed by name, so a new one could silently never run | Alone | All `test_*.py` files run |

Two more were our own doing and never published: a fix for dropped connections that would have used up all connections (`test_the_pool_does_not_run_dry`), and the blocked connections described under QG-10, which were in the audited code too.

## Still open

- Scans run inside the web request. A separate worker needs a paid server.
- Registering an address that is already taken says so.
- Proof of control over an asset is checked once, not again later.
- Sending through Zoho, live Google sign-in and payments have not been tested with live accounts. The screen for linking Google has been built and its server side tested, but nobody has clicked through it with a real Google account.
- Render: whether its database account may create the restricted role, and whether its Python has OpenSSL 3.5, is unknown. `/health` answers both after a start. Neon should allow the first.
- Go, Rust, C and C++ names are not followed through constants and wrappers.
- Opening a report is not in the security log.
- No penetration test, no screen-reader test, no practised incident plan.

## Check it yourself

    git clone --branch v4/audit-fixes https://github.com/cybersupe/quantumguard && cd quantumguard
    pip install -r requirements-dev.txt
    createdb qg_test
    TEST_DATABASE_URL=postgresql://localhost/qg_test python -m pytest -rs
    python tests/audit_probe.py                     # with TEST_DATABASE_URL set
    python ops/self_scan.py && python ops/secret_scan.py
    git diff 753f012 v4/audit-fixes

Do not use a shallow clone: one test needs version 3 from the history, and is skipped without it.
