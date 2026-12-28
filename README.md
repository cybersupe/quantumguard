# QuantumGuard

[![QuantumGuard](https://quantumguard-api.onrender.com/badge/cybersupe/quantumguard)](https://quantumguard.site)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

Finds cryptography that needs replacing in code, dependencies and live domains, and helps you plan the move to post-quantum standards. Made by Mangsri QuantumGuard LLC. Free during the beta: [quantumguard.site](https://quantumguard.site).

## Why

Large enough quantum computers would break RSA, elliptic-curve and Diffie-Hellman cryptography. NIST published replacements in August 2024 (FIPS 203, 204 and 205). Its transition report, IR 8547 (final, October 2026), deprecates the old methods after 2030 and disallows them after 2035. The first step is knowing where you use them.

## What it does

- **Code:** Python, JavaScript, TypeScript, Java, Go, Rust, C and C++. Each finding has a file, a line, a confidence level and a suggested replacement
- **Dependencies:** requirements.txt, package.json, go.mod, pom.xml, Cargo.toml and Gemfile
- **Domains:** TLS version, cipher and certificate, and whether a completed, authenticated handshake used post-quantum key exchange (told apart from a server that only offers it)
- **Inventory:** what needs replacing and what is fine, with a CycloneDX 1.6 CBOM export
- **Migration plan:** tasks with an owner, a date and the number of uses left in the newest scan
- **Scheduled checks:** daily or weekly, for domains and repositories you prove you control, with alerts
- **Teams:** roles, invitations, API keys, a security log and two-step sign-in

It does not certify compliance, and it cannot prove that a system is safe.

---

## How accurate is it?

It finds uses of cryptography that match its rules, and it misses uses it has no rule for. A score of 100 means no rule matched; it is not proof that code is safe. See [docs/ACCURACY.md](docs/ACCURACY.md).

---

## Add a Badge to Your Repo

```markdown
[![QuantumGuard](https://quantumguard-api.onrender.com/badge/YOUR_USERNAME/YOUR_REPO)](https://quantumguard.site)
```

---

## Vulnerabilities Detected

### Code

| Algorithm | Severity | PQC Replacement | NIST Standard |
|-----------|----------|-----------------|---------------|
| RSA | CRITICAL | ML-KEM | FIPS 203 |
| ECC / ECDSA | CRITICAL | ML-DSA | FIPS 204 |
| X25519 / Ed25519 / X448 / Ed448 | HIGH | Hybrid X25519MLKEM768 / ML-DSA | FIPS 203 / 204 |
| Diffie-Hellman | HIGH | ML-KEM | FIPS 203 |
| DSA | HIGH | ML-DSA | FIPS 204 |
| MD5 | HIGH | SHA-256 or SHA3-256 | FIPS 180-4 / 202 |
| SHA-1 | HIGH | SHA-256 or SHA3-256 | FIPS 180-4 / 202 |
| RC4 / ARC4 | CRITICAL | AES-256-GCM | — |
| DES / 3DES | CRITICAL | AES-256-GCM | — |
| ECB Mode | HIGH | AES-256-GCM | — |
| Weak TLS | HIGH | TLS 1.3 minimum | — |
| Hardcoded Secrets | HIGH | Secrets Manager | — |
| JWT None Algorithm | CRITICAL | Verify signatures with an explicit algorithm | — |
| MD4 | CRITICAL | SHA-256 or SHA3-256 | FIPS 180-4 / 202 |

### Dependencies

| Ecosystem | Flagged Libraries |
|-----------|-----------------|
| Python | pycrypto, pycryptodome, rsa, ecdsa, paramiko, pyopenssl, tlslite-ng |
| Node.js | node-rsa, node-forge, elliptic, jsencrypt, crypto-js, jsonwebtoken, ssh2 |
| Java | bcprov-jdk15on, bcprov-jdk18on, commons-codec |
| Go | golang.org/x/crypto (rsa/ecdsa sub-packages) |
| Rust | rsa crate, md5 crate |
| Ruby | openssl gem, bcrypt-ruby |

---

## Use the API

```bash
# Code scan
curl -X POST https://quantumguard-api.onrender.com/scan-github \
  -H "Content-Type: application/json" \
  -d '{"github_url": "https://github.com/your/repo"}'

# Dependency scan
curl -X POST https://quantumguard-api.onrender.com/scan-dependencies \
  -H "Content-Type: application/json" \
  -d '{"github_url": "https://github.com/your/repo"}'

# TLS analysis
curl -X POST https://quantumguard-api.onrender.com/analyze-tls \
  -H "Content-Type: application/json" \
  -d '{"domain": "yourdomain.com"}'
```

Or just go to **[quantumguard.site](https://quantumguard.site)** — no install, no signup.

---

## API Reference

Every address, with who may use it: [docs/API.md](docs/API.md).

---

## Use it in GitHub Actions

Add to `.github/workflows/quantumguard.yml`:

```yaml
name: QuantumGuard
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

env:
  SCORE_THRESHOLD: "60"
  CRITICAL_THRESHOLD: "10"

jobs:
  quantum-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - run: pip install -r requirements.txt
      - name: QuantumGuard Security Gate
        run: |
          python -c "
          from scanner.scan import scan_directory, calculate_score
          findings = scan_directory('.')
          score = calculate_score(findings)
          critical = sum(1 for f in findings if f['severity']=='CRITICAL' and f.get('confidence')!='LOW')
          print(f'Score: {score}/100 | Critical: {critical}')
          exit(1) if critical > 10 or score < 60 else exit(0)
          "
```

This blocks any PR with more than 10 critical findings or score below 60.

---

## Pricing

Free during the beta, with no card needed: 10 scans a day without an account, 100 when signed in.

---

## Security

- Uploaded and downloaded code is extracted to a private temporary directory and deleted when the scan ends
- Role-based access, tenant isolation, hashed API keys and an append-only audit log
- SSRF, ZIP bomb and path traversal protection
- Secrets found in code are redacted from results

Details: [docs/DEVELOPER.md](docs/DEVELOPER.md).

---

## Run it yourself

```bash
pip install -r requirements.txt
export ENVIRONMENT=development DATABASE_URL=postgresql://localhost/quantumguard JWT_SECRET_KEY="$(openssl rand -hex 32)"
uvicorn api:app --port 8000

cd dashboard && npm ci
VITE_API_URL=http://localhost:8000 npm run dev
```

Or copy `.env.example` to `.env` and run `docker compose up`. More: [docs/DEVELOPER.md](docs/DEVELOPER.md).

## Documents

[User guide](docs/USER-GUIDE.md), [developer guide](docs/DEVELOPER.md), [API](docs/API.md), [accuracy](docs/ACCURACY.md), [deployment](docs/DEPLOYMENT.md), [staging](docs/STAGING.md), [key rotation](docs/KEY-ROTATION.md), [incidents](docs/INCIDENT-RESPONSE.md), [audit fixes](docs/AUDIT-FIXES.md), [readiness and known issues](docs/READINESS.md), [roadmap](docs/ROADMAP.md), [changes](CHANGELOG.md)

---

## License

AGPL v3 — Free for everyone, forever.


QuantumGuard is not affiliated with or endorsed by NIST.
