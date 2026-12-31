# How QuantumGuard judges a network

Rules live in `core/cryptorules.py`. Collectors report facts; the service judges them when someone looks, so a better rule applies at once to everything already found.

## Severity

| | Meaning |
|---|---|
| Critical | Protection is missing now: no encryption, or an expired certificate |
| High | A known weakness that can be used today, or a certificate that ends within 30 days |
| Medium | Weaker than it should be, or traffic recorded now could be read by a future quantum computer |
| Low | Matters only once a large quantum computer exists, or prepares for that |

"Weak today" and "For quantum" are separate, because the first is urgent and the second is a plan.

## Evidence behind each kind of result

| Result | How we know |
|---|---|
| TLS versions, ciphers | The server chose them when we offered them. Weak ciphers are asked for as a group |
| Post-quantum TLS "Yes" | We completed a TLS 1.3 handshake with a hybrid ML-KEM group |
| Post-quantum TLS "No" | The server refused with a TLS alert. Anything else is "no clear answer" and never a finding |
| SSH | The lists the server sends before sign-in |
| Certificates | The certificate itself. Trust chains are not checked |
| Libraries | The package database. Vendors fix problems in old versions, so an old number is never called a vulnerability |
| Settings | Single lines in known files. Includes and overrides are not worked out |

## Readiness score

    Safe today                     40 points × services without critical or high findings that matter now
    Post-quantum key exchange      40 points × TLS services that completed it, and SSH services that offer ML-KEM
    Post-quantum certificates      20 points × certificates with an ML-DSA or SLH-DSA key

Each part gives its share. A part with nothing to measure is left out and the rest is scaled to 100. Without any TLS or SSH service there is no score. The weights are our judgment. sntrup761, which older OpenSSH offers, is post-quantum but not a NIST standard: it is not a finding, and does not count towards the score.

## Dates

NIST IR 8547 (final, October 2026): RSA, elliptic-curve and Diffie-Hellman methods are deprecated after 2030 and disallowed after 2035, at every key size.

## Standards

`core/standards.py` links each rule to requirements it may give evidence for. QuantumGuard never says that a requirement is met, and certifies nothing.

## Measured accuracy

The lab (`lab/lab.py`) runs 15 real services with known settings: nginx, OpenSSH, OpenSSL and Go servers, and mail and database protocols. An automatic test demands an exact match for every service and certificate, and that a forbidden address is never touched.

| Version | Services right | Certificates right | Missed | False alarms |
|---|---|---|---|---|
| First run, December 31, 2026 | 13 of 15 | 11 of 11 | 1 | 1 |
| After repairs | 15 of 15 | 11 of 11 | 0 | 0 |

The false alarm was HMAC-SHA-1, which every OpenSSH offers by default. The miss was RSA key exchange combined with RC4 or Triple DES.

**This is our own lab, and the rules were repaired with it.** It proves that these cases work. It is not a measure of accuracy in a real company. The pilot should produce that: see PILOT.md.
