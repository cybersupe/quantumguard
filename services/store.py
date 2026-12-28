"""Saved scan reports. Code snippets are never saved, only where a match is and what it is."""

import hashlib
import json
import re
from collections import Counter
from typing import Any, Optional

RULES_VERSION = 2          # raise when detection rules change, so comparisons can say so
MAX_SAVED = 2000
KEEP = ("file", "line", "vulnerability", "severity", "confidence", "priority", "usage_context", "replacement",
        "hybrid", "is_test_file", "is_library_file")
QUANTUM = {"RSA", "ECC", "ECC_MODERN", "DH", "DSA", "SHA256_SIGNED", "WEAK_KEY_SIZE"}


def target_key(kind: str, target: str) -> str:
    if kind == "tls":
        return f"domain:{target.lower()}"
    if kind in ("github", "unified", "dependency"):
        name = re.sub(r"^https?://(www\.)?github\.com/", "", target.strip().lower()).removesuffix(".git").strip("/")
        return f"repository:{name}"
    return f"{kind}:{target.lower()}"


def slim(findings: list) -> list:
    """Keep what a report needs. The id is stable when a line only moves up or down the file."""
    seen, out = Counter(), []
    for f in findings[:MAX_SAVED]:
        code = re.sub(r"\s+", "", str(f.get("code", "")))
        base = f"{f.get('file')}|{f.get('vulnerability')}|{code}"
        seen[base] += 1
        out.append({"id": hashlib.sha256(f"{base}|{seen[base]}".encode()).hexdigest()[:16],
                    **{k: f[k] for k in KEEP if f.get(k) not in (None, False)}})
    return out


def code_report(report: dict, accepted: Optional[list] = None) -> dict:
    summary = report.get("scan_summary") or {}
    return {"type": "code", "rules": RULES_VERSION, "findings": slim(report.get("findings") or []),
            "files_scanned": summary.get("files_scanned"), "languages": summary.get("languages_detected"),
            "explanation": report.get("score_explanation"), "readiness": report.get("pqc_readiness"),
            "accepted": accepted or [], "warning": report.get("warning")}


def tls_report(result: dict) -> dict:
    keep = ("domain", "tls_version", "cipher_suite", "cipher_bits", "grade", "grade_description", "pqc_key_exchange_status",
            "pqc_group", "issues", "strengths", "certificate", "nist_recommendation", "quantum_explanation", "key_exchange")
    return {"type": "tls", "rules": RULES_VERSION, **{k: result.get(k) for k in keep}}


def compare(old: dict, new: dict) -> dict[str, Any]:
    if old.get("type") == "tls":
        fields = {"grade": "Grade", "tls_version": "TLS version", "cipher_suite": "Cipher", "pqc_key_exchange_status": "Post-quantum key exchange"}
        changes = [{"field": label, "before": old.get(k), "after": new.get(k)} for k, label in fields.items() if old.get(k) != new.get(k)]
        return {"type": "tls", "changes": changes}
    before, after = ({f["id"]: f for f in r.get("findings", [])} for r in (old, new))
    return {"type": "code", "added": [after[i] for i in after if i not in before], "fixed": [before[i] for i in before if i not in after],
            "unchanged": len(before.keys() & after.keys()), "rules_changed": old.get("rules") != new.get("rules")}


def dumps(report: Optional[dict]) -> Optional[str]:
    return None if report is None else json.dumps(report, default=str)
