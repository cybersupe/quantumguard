# Changelog

## 3.1.0 (not released)

### Fixed
- Scan screen, analytics and demo no longer show invented data.
- Results no longer say "Quantum Safe", "COMPLIANT" or "PQC-READY". Wording follows the findings.
- Weak hashes are counted as hashes, not TLS.
- Unified score leaves out parts that were not checked.
- CSV exports cannot run scanned code as formulas.
- Agility and unified scans count towards the signed-in limit, not the anonymous one.
- Comments and docstrings are no longer reported.
- MD5, SHA-1 and SHA-256 explanations corrected. BLAKE3 is no longer offered as a NIST replacement.

### Added
- Much wider detection rules in all 8 languages, with an accuracy test on every change.
- A web address for every page, a sitemap, a preview image and security headers.
- Scan trends from the person's own history.
- Scoring rules and a CI example in the documentation page.

### Removed
- Claims for features that do not exist, the 99.9% uptime promise, placeholder employees, the EIN.
- Duplicate privacy, terms and about pages (they now lead to the in-app versions).
- Unused code: `scanner/ast_engine`, old page copies, test archives, two outdated social posts.

### Scores will change
More is found, so some repositories will score lower than before.
