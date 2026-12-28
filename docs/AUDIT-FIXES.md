# Fixes after the outside audit of December 28, 2026

Branch `v4/audit-fixes`. Start of the audited code: `753f012` on `v4/platform`. **Nothing here is merged or live.**

The five findings below were named in the founder's message. The outside report itself was not available to us, so its other findings still need to be compared with this list.

Every test named here is in `tests/test_audit_findings.py`. All of the first 24 were run against `753f012` plus the connection fix that followed it, and failed there. They pass on this branch.

## Named findings

| # | Finding | Confirmed? | Fix | Test |
|---|---|---|---|---|
| 1 | E-mail confirmation was not enforced without Zoho | Yes. Someone could register another person's address and accept an invitation sent to it | `need_verified` in `services/accounts.py` never makes an exception. Creating, inviting, joining and scheduling need a proven address. Without e-mail, Google sign-in is the only way to prove one. Invitations are not even shown before that | `test_unconfirmed_address_cannot_share_data_even_without_email` |
| 2 | Former members could open organization scans they had run | Yes, in reports, comparison, CBOM, list, overview, inventory, export and history. They could delete them too | `scope()` in `services/scans.py`: a scan with an organization is reachable only through membership | `test_former_member_loses_organization_scans` |
| 3 | Going back to 3.0.0 skipped the second step | Yes. Version 3 checks only `hashed_password` | While two-step sign-in is on, the real hash moves to `mfa_password_hash` and `hashed_password` holds one that nothing matches. A database constraint enforces it. Version 3 answers "wrong password" | `test_real_version_3_refuses_a_two_step_account` starts the real version 3 code |
| 4 | Source files over 1 MB were skipped silently | Yes, and they were counted as scanned | Each scan reports `coverage`: files not read, why, folders left out, time and file limits. Shown in the report, CBOM, badge, plan, inventory and alerts. A partial score reads "at most" | `test_oversized_and_long_line_files_are_reported` and four more |
| 5 | Only 2,000 findings were stored, so comparisons were wrong | Yes | The limit is 20,000, most serious first, and reports say when it is reached. A finding counts as fixed or new only if both scans could have shown it. The rest is listed as "not compared" | `test_more_than_2000_findings_compare_exactly` and three more |

## Found by us in the same pass

| Finding | Fix |
|---|---|
| Pressing the link in a confirmation e-mail confirmed an account that a stranger had made with your address | The link works only for the person signed in to that account |
| A stranger's two-step sign-in survived when the address's owner reset the password | It is removed if the address was not proven before |
| API keys kept working after the person who made them was removed or lost the admin role | They are revoked, and the message says how many |
| Deleting an account deleted its organization's scans | They stay, without the person's name. Private scans go |
| Lines over 500 characters were skipped silently | Lines up to 50,000 characters are read in overlapping pieces. Longer ones are reported |
| A file that caused an error, or a huge file in a ZIP, vanished without a word | Reported as not read |
| A package file that could not be read counted as "no vulnerable packages" | Reported as not read |
| The agility check had no size or time limit | Same limits as the scan |
| Old scans were deleted only if an outside timer was set up, although the privacy policy promises one year | Also done by the server itself |
| No alert when detection rules changed or a scheduled check was incomplete | Both are reported |
| The badge said "low risk" | It shows only the score, or "partial scan" |
| Our own CI gate allowed 10 critical findings, called the result "Safe to merge", and did not see unread files | It allows no critical or high finding and no unread file, and makes no such claim |
| Test files had to be listed by name, so a new one could silently never run | All `test_*.py` files run |
| Our fix for dropped database connections, made on this day and never published, would have used up all connections | Fixed: `test_the_pool_does_not_run_dry` |

## Still open

These are known and not fixed here:

- The sign-in token is kept in browser storage, not in a cookie that scripts cannot read.
- Tenant separation is enforced in the application, not also by PostgreSQL row-level security.
- Password guessing is limited by address, not also by account.
- Registering an address that is already taken says so.
- Proof of control over an asset is checked once, not again later.
- Rate limits are per server process unless Redis is set up.
- Scans run inside the web request.
- Sending through Zoho, live Google sign-in and payments have not been tested with live accounts.

## Check it yourself

    git clone --branch v4/audit-fixes https://github.com/cybersupe/quantumguard && cd quantumguard
    pip install -r requirements-dev.txt
    createdb qg_test
    TEST_DATABASE_URL=postgresql://localhost/qg_test python -m pytest -rs
    python ops/self_scan.py
    git diff 753f012 v4/audit-fixes

Do not use a shallow clone: one test needs version 3 from the history, and is skipped without it.
