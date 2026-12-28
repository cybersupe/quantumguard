"""Saved scan reports. Code snippets are never saved, only where a match is and what it is."""

import hashlib
import json
import re
from collections import Counter
from typing import Any, Optional

RULES_VERSION = 3          # raise when detection rules change, so comparisons can say so
MAX_SAVED = 20_000         # the most serious are kept; a report says when some were left out
KEEP = ("file", "line", "vulnerability", "severity", "confidence", "priority", "usage_context", "replacement",
        "hybrid", "is_test_file", "is_library_file", "resolved")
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
    for f in findings:
        code = re.sub(r"\s+", "", str(f.get("code", "")))
        base = f"{f.get('file')}|{f.get('vulnerability')}|{code}"
        seen[base] += 1
        out.append({"id": hashlib.sha256(f"{base}|{seen[base]}".encode()).hexdigest()[:16],
                    **{k: f[k] for k in KEEP if f.get(k) not in (None, False)}})
    if len(out) > MAX_SAVED:
        rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        out = sorted(out, key=lambda f: (rank.get(f.get("confidence"), 3) == 3, rank.get(f.get("severity"), 3)))[:MAX_SAVED]
    return out


def code_report(report: dict, accepted: Optional[list] = None) -> dict:
    summary, findings = report.get("scan_summary") or {}, report.get("findings") or []
    return {"type": "code", "rules": RULES_VERSION, "findings": slim(findings), "findings_total": len(findings),
            "findings_truncated": len(findings) > MAX_SAVED, "coverage": report.get("coverage"),
            "files_scanned": summary.get("files_scanned"), "languages": summary.get("languages_detected"),
            "explanation": report.get("score_explanation"), "readiness": report.get("pqc_readiness"),
            "accepted": accepted or [], "warning": report.get("warning")}


def tls_report(result: dict) -> dict:
    keep = ("domain", "tls_version", "cipher_suite", "cipher_bits", "grade", "grade_description", "pqc_key_exchange_status",
            "pqc_group", "issues", "strengths", "certificate", "nist_recommendation", "quantum_explanation", "key_exchange",
            "pqc_handshake_verified", "pqc_tested_by")
    return {"type": "tls", "rules": RULES_VERSION, **{k: result.get(k) for k in keep}}


def compare(old: dict, new: dict) -> dict[str, Any]:
    if old.get("type") == "tls":
        fields = {"grade": "Grade", "tls_version": "TLS version", "cipher_suite": "Cipher", "pqc_key_exchange_status": "Post-quantum key exchange"}
        changes = [{"field": label, "before": old.get(k), "after": new.get(k)} for k, label in fields.items() if old.get(k) != new.get(k)
                   # Older reports called both a verified and an offered key exchange "supported": not a change on the server
                   and not (k == "pqc_key_exchange_status" and old.get(k) == "supported" and new.get(k) in ("capable", "negotiated"))
                   and not (k == "grade" and old.get("pqc_key_exchange_status") == "supported" and {old.get(k), new.get(k)} == {"A", "A+"})]
        return {"type": "tls", "changes": changes}
    before, after = ({f["id"]: f for f in r.get("findings", [])} for r in (old, new))
    seen_before, seen_after = _reader(old, new), _reader(new, old)
    gone, fresh = [before[i] for i in before if i not in after], [after[i] for i in after if i not in before]
    return {"type": "code", "added": [f for f in fresh if seen_before(f)], "fixed": [f for f in gone if seen_after(f)],
            # Missing from one report only because that scan did not read the file, or did not keep the finding
            "not_compared": [{**f, "in": "old"} for f in gone if not seen_after(f)] + [{**f, "in": "new"} for f in fresh if not seen_before(f)],
            "unchanged": len(before.keys() & after.keys()), "rules_changed": old.get("rules") != new.get("rules"),
            "complete": complete(old) and complete(new)}


def complete(report: dict) -> bool:
    """Whether the report covers every source file and every finding. Unknown counts as no."""
    return bool((report.get("coverage") or {}).get("complete")) and not report.get("findings_truncated")


def _reader(report: dict, other: dict):
    """A test: would this report show the finding if it were there?"""
    cover = report.get("coverage")
    listed = (cover or {}).get("skipped") or []
    if (cover is None or report.get("findings_truncated") or cover.get("timed_out") or cover.get("file_limit_reached")
            or cover.get("skipped_count", 0) > len(listed)):
        return lambda f: False
    # A file only partly read both times was read the same way both times
    missed = {s["file"] for s in listed} - {s["file"] for s in ((other.get("coverage") or {}).get("skipped") or [])}
    return lambda f: f.get("file") not in missed


def dumps(report: Optional[dict]) -> Optional[str]:
    return None if report is None else json.dumps(report, default=str)
