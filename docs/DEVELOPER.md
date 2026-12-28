# QuantumGuard developer guide

Live: 3.0.0. In review: 3.1.0 on `v3.1/audit-and-redesign`. Updated 28 December 2026. See also AUDIT-2026-12-28.md, ACCURACY.md and ROADMAP.md.

## Layout

| Path | Purpose |
|---|---|
| `api.py` | FastAPI app: accounts, organisations, scans, billing |
| `core/netguard.py` | SSRF guard; every user-supplied host goes through it |
| `core/archive.py` | ZIP extraction limits |
| `core/rbac.py` | Roles and permissions |
| `core/keys.py`, `core/ratelimit.py` | API keys, client identity, daily quotas |
| `scanner/scan.py` | Walks code, applies rules, scores |
| `scanner/patterns.py`, `ast_scanner.py`, `js_ast_scanner.py` | Detection rules |
| `scanner/pqc_readiness.py` | ML-KEM, ML-DSA and SLH-DSA assessment |
| `scanner/tls_analyzer.py` | TLS analysis and post-quantum handshake probe |
| `scanner/cbom.py` | CycloneDX 1.6 export |
| `dashboard/` | React UI |
| `dashboard/src/assessment.js` | The only place that words risk or compliance. Never say safe or compliant |
| `dashboard/src/routes.js` | Page addresses; keep `public/sitemap.xml` in step |
| `examples/`, `scripts/build_demo.py` | Sample app and the demo built from it; rerun after changing rules |
| `tests/accuracy/` | Labelled samples and the accuracy measurement |

## Run and test

```bash
pip install -r requirements-dev.txt
export JWT_SECRET_KEY="$(openssl rand -hex 32)"
uvicorn api:app --reload

TEST_DATABASE_URL=postgresql://postgres@localhost/qg_test python -m pytest
cd dashboard && npm ci && npm test -- --watchAll=false && npm run build
```

Use a disposable test database. Without `TEST_DATABASE_URL` the tenancy tests are skipped; without
Node.js 24 the real post-quantum TLS tests are skipped. CI does not allow skips.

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

An owner or admin calls `POST /org/api-keys` with `{"name": "ci", "expires_in_days": 90}`. The key is
shown once. Send it as `X-API-Key` to the scan endpoints. Keys cannot administer an organisation.

## Detection notes

- All elliptic curves, including X25519 and Ed25519, are quantum-vulnerable. NIST IR 8547 (final,
  October 2026) deprecates them after 2030 and disallows them after 2035.
- X25519 in a file that also uses ML-KEM is treated as probable hybrid key exchange.
- Kyber, Dilithium and SPHINCS+ are reported as draft versions: they do not interoperate with FIPS 203/204/205.
- TLS result `unknown` means the server gave no clear answer. It is not a fail.
- `.quantumguardignore` excludes files by glob. The number excluded is always shown in the result.
- Scores changed from v2: Go, Rust and C lines are no longer counted twice, `lib/` is no longer
  ignored, and Curve25519 is now reported. Do not compare v2 and v3 scores directly.

## Deploying v3 (needs founder approval)

1. Back up PostgreSQL.
2. Set a new `JWT_SECRET_KEY` of 32 or more characters. Everyone signs in again.
3. Remove `API_KEY` from Render. Its old value is public in Git history and must never be reused.
4. Confirm `STRIPE_WEBHOOK_SECRET`. Subscribe the webhook to `checkout.session.completed` and
   `customer.subscription.updated`, `.deleted` and `.paused`.
5. Set `FIREBASE_ADMIN_SDK_JSON`; without it Google users cannot use billing.
6. On Render the visitor address comes from Cloudflare automatically. Elsewhere set `TRUSTED_PROXY_HOPS`.
   Render does not deploy merges by itself at the moment: use Manual Deploy, Deploy latest commit.
7. Compare `firestore.rules` with the live rules, then deploy them. If browsers can write `plan`,
   anyone can give themselves Pro.
8. Do not set `REACT_APP_API_URL` in Vercel unless the API moves: an old value there broke the site on 28 December.
9. Deploy the backend and the frontend together: the old UI cannot use the new billing endpoints.
10. Tables are created and upgraded automatically at startup.

## Known gaps

- **No e-mail verification or password reset.** Someone could register an address they do not own
  and accept an invitation sent to it. Needs an e-mail provider. Do this before inviting customers.
- No MFA or SSO/SAML.
- Tenant isolation is enforced in queries and tested; PostgreSQL row-level security is not added yet.
- Google sign-ins cannot use organisations and keep their history in Firestore.
- Payments are off during the free beta (`BILLING_ENABLED`, `REACT_APP_BILLING`). Organisation subscriptions and seats do not exist.
- API keys and the audit log have no screens yet; use the API.
- Rate limits are per process unless Redis is configured.
- Full scan results are not stored, so scans cannot be compared over time.
- JavaScript, Go, Java, Rust and C use text patterns, not parsing. Expect some wrong findings.
- `react-scripts` is unmaintained and brings `npm audit` findings, mostly in build tools. Plan a move to Vite.
