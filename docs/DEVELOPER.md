# QuantumGuard developer guide

Live: 3.0.0. In review: 4.0.0 on `v4/platform`. Updated 28 December 2026.

## Layout

| Path | Purpose |
|---|---|
| `api.py` | FastAPI app: base accounts, organizations, scanning, billing |
| `services/accounts.py` | E-mail confirmation, password reset, Google, two-step sign-in, profile, export, deletion |
| `services/scans.py`, `store.py` | Saved reports, comparison, inventory, overview |
| `services/assets.py` | Assets, proof of control, scheduled checks, alerts |
| `services/plan.py`, `business.py` | Migration plan; contact, administration, demo |
| `core/migrations.py` | Database changes, applied once each at start |
| `core/netguard.py` | SSRF guard; every user-supplied host goes through it |
| `core/archive.py` | ZIP extraction limits |
| `core/sessions.py`, `tokens.py`, `settings.py` | Sessions and asking again; signing keys; refusing unsafe settings |
| `core/limitstore.py` | Rate-limit counters in PostgreSQL |
| `core/rbac.py`, `keys.py`, `ratelimit.py`, `totp.py`, `mailer.py` | Roles, API keys, limits, two-step codes, e-mail |
| `scanner/patterns.py`, `ast_scanner.py`, `js_ast_scanner.py` | Detection rules |
| `scanner/java_flow.py`, `script_flow.py` | Follow constants, aliases and wrappers to the crypto call |
| `scanner/scan.py`, `inventory.py`, `cbom.py` | Walks code and scores; acceptable algorithms; CycloneDX 1.6 export |
| `scanner/tls_analyzer.py`, `pqc_readiness.py` | TLS analysis, verified post-quantum handshake, ML-KEM, ML-DSA and SLH-DSA assessment |
| `dashboard/src/site`, `dashboard/src/app` | Public pages; signed-in app |
| `dashboard/src/lib.js` | API client and every sentence about risk. Never say safe or compliant |
| `dashboard/src/site/meta.js` | Title and description of each public page; the sitemap is built from it |
| `examples/` | Sample projects that fill the demo |
| `tests/accuracy/`, `tests/e2e/` | Accuracy measurement; browser journeys |

## How a request flows

The browser on `quantumguard.site` (Vercel) calls the API (Render). The session travels in an HttpOnly cookie; programs may use a bearer token. The API checks the session and the role, then reads PostgreSQL with the organization taken from the token. Code is downloaded or unpacked into a private folder, read, and deleted. Only file names, line numbers and algorithms are saved.

Tables: `users`, `email_tokens`, `organizations`, `org_members`, `org_invitations`, `api_keys`, `audit_log` (append-only by trigger), `scan_history` (with the saved report), `assets`, `plan_tasks`, `notifications`, `notification_reads`, `leads`, `scan_ratings`, `sessions`, `identities`, `auth_failures`, `rate_limits`, `deployment`, `schema_migrations`.

`db_cursor()` works as the role `quantumguard_tenant` during a request: PostgreSQL shows only rows of the signed-in person and their organization. `system_cursor()` sees everything. Use it only for signing in, joining, administration and scheduled work. Never open a second cursor inside the first; the tests fail if you do.

## Run and test

```bash
pip install -r requirements-dev.txt
export JWT_SECRET_KEY="$(openssl rand -hex 32)" ENVIRONMENT=development
uvicorn api:app --reload

TEST_DATABASE_URL=postgresql://postgres@localhost/qg_test python -m pytest
cd dashboard && npm ci && npm test && npm run build
```

Use a disposable test database. Without `TEST_DATABASE_URL` the tenancy tests are skipped; without
Node.js 24 the real post-quantum TLS tests are skipped. CI does not allow skips.

Browser journeys: see the `browser-tests` job in `.github/workflows/quantum-scan.yml`.

## Roles

| | viewer | auditor | member | admin | owner |
|---|---|---|---|---|---|
| See organisation and scans | yes | yes | yes | yes | yes |
| Add scans to the organisation | | | yes | yes | yes |
| Read audit log | | yes | | yes | yes |
| Invite and remove members, manage API keys | | | | yes | yes |
| Grant or remove admin | | | | | yes |

Rules to keep:

- An organisation always comes from `require(Perm.X)`, never from the request.
- Billing identity always comes from the token; Stripe ownership is confirmed through metadata.
- Connect only to an address returned by `resolve_public`. Never resolve a name twice.
- Unexpected errors return a reference, never the exception text.

## API keys (for CI)

An owner or admin creates a key under Team. It is shown once. Send it as `X-API-Key` to the scan endpoints. Keys cannot administer an organisation.

## Detection notes

- All elliptic curves, including X25519 and Ed25519, are quantum-vulnerable. NIST IR 8547 (final,
  October 2026) deprecates them after 2030 and disallows them after 2035.
- X25519 in a file that also uses ML-KEM is treated as probable hybrid key exchange.
- Kyber, Dilithium and SPHINCS+ are reported as draft versions: they do not interoperate with FIPS 203/204/205.
- TLS result `unknown` means the server gave no clear answer. It is not a fail.
- `.quantumguardignore` excludes files by glob. The number excluded is always shown in the result.
- Scores changed from v2: Go, Rust and C lines are no longer counted twice, `lib/` is no longer
  ignored, and Curve25519 is now reported. Do not compare v2 and v3 scores directly.

## Deploying and known gaps

See DEPLOYMENT.md and READINESS.md.

## Rules for changes

- Work on a branch. Never push to `main` without review and passing checks.
- A new detection rule needs a sample that it must find and one that it must not. Then rerun `tests/accuracy`.
- A new table needs a decision in `tests/test_isolation.py`: isolated by a policy, or out of reach for requests.
- A new route needs a permission check and a test in which another organization is refused.
- Do not advertise a feature before a test proves it.
