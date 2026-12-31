"""Scans this project with its own scanner and fails if anything is found or left unread. Used by CI."""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from scanner.scan import calculate_score, scan_directory  # noqa: E402

# True findings in our own product that we know and accept for now. They stay in the report; anything else fails the check
KNOWN = {
    ("services/collectors.py", "ECC"): "Collectors sign with ECDSA P-256, and our small certificate authority uses P-384. Not quantum-safe. Signatures are checked at once and never trusted later. ML-DSA is available in the libraries we use, and the change is on the roadmap",
    ("services/sso.py", "SHA256_SIGNED"): "The customer's identity provider chooses how it signs, and we accept these",
}
stats: dict = {}
everything = scan_directory(".", stats)
known = [f for f in everything if (f["file"], f["vulnerability"]) in KNOWN]
findings = [f for f in everything if f not in known]
real = [f for f in findings if f["confidence"] != "LOW"]
score = calculate_score(findings)
passed = stats["complete"] and not any(f["severity"] in ("CRITICAL", "HIGH") for f in real) and score >= 90
lines = [f"## QuantumGuard self-scan: {'passed' if passed else 'failed'}", "",
         f"Score {score} out of 100. {len(real)} finding(s) of medium or high confidence, {len(findings) - len(real)} low.",
         f"{stats['files_scanned']} files read, {stats['skipped_count']} not read or partly read, {stats['files_ignored']} left out by .quantumguardignore.", ""]
lines += [f"- {f['vulnerability']} ({f['severity'].lower()}): `{f['file']}:{f['line']}`" for f in real[:25]]
lines += ["", f"{len(known)} known and accepted for now:", *(f"- {algorithm} in `{file}`, {sum(1 for f in known if (f['file'], f['vulnerability']) == (file, algorithm))} places. {why}." for (file, algorithm), why in KNOWN.items())]
lines += [f"- Not read: `{s['file']}`, {s['reason']}" for s in stats["skipped"][:25]]
lines += ["", "This says only that our own rules matched nothing serious. It is not proof that the code is safe, and not a review."]
text = "\n".join(lines) + "\n"
print(text)
os.makedirs("reports", exist_ok=True)
Path("reports/self-scan.md").write_text(text, "utf-8")
Path("reports/self-scan.json").write_text(json.dumps({"score": score, "passed": passed, "coverage": stats, "findings": findings, "known": known}, indent=2), "utf-8")
sys.exit(not passed)
