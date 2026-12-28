"""Scans this project with its own scanner and fails if anything is found or left unread. Used by CI."""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
from scanner.scan import calculate_score, scan_directory  # noqa: E402

stats: dict = {}
findings = scan_directory(".", stats)
real = [f for f in findings if f["confidence"] != "LOW"]
score = calculate_score(findings)
passed = stats["complete"] and not any(f["severity"] in ("CRITICAL", "HIGH") for f in real) and score >= 90
lines = [f"## QuantumGuard self-scan: {'passed' if passed else 'failed'}", "",
         f"Score {score} out of 100. {len(real)} finding(s) of medium or high confidence, {len(findings) - len(real)} low.",
         f"{stats['files_scanned']} files read, {stats['skipped_count']} not read or partly read, {stats['files_ignored']} left out by .quantumguardignore.", ""]
lines += [f"- {f['vulnerability']} ({f['severity'].lower()}): `{f['file']}:{f['line']}`" for f in real[:25]]
lines += [f"- Not read: `{s['file']}`, {s['reason']}" for s in stats["skipped"][:25]]
lines += ["", "This says only that our own rules matched nothing serious. It is not proof that the code is safe, and not a review."]
text = "\n".join(lines) + "\n"
print(text)
os.makedirs("reports", exist_ok=True)
Path("reports/self-scan.md").write_text(text, "utf-8")
Path("reports/self-scan.json").write_text(json.dumps({"score": score, "passed": passed, "coverage": stats, "findings": findings}, indent=2), "utf-8")
sys.exit(not passed)
