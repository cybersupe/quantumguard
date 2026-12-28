"""Post-quantum readiness: which FIPS 203/204/205 algorithms are used, and which are needed.

Evidence is an identifier or an exact algorithm-name literal in application code. A
mention in a comment, in prose, in tests or in vendored code does not count as adoption.
"""

import fnmatch
import os
import re
from typing import Any, Dict, List

from scanner.lines import pieces

_EXTENSIONS = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".java", ".go", ".rs",
               ".c", ".cpp", ".cc", ".h", ".hpp"}
_MAX_BYTES = 1024 * 1024
_MAX_EVIDENCE = 20

# (standardised form, pre-standard form). The drafts do not interoperate with the FIPS versions.
_FAMILIES = {
    "ML-KEM": {
        "standard": "FIPS 203", "purpose": "key establishment",
        "final": re.compile(r"\b\w*(?:mlkem|ml_kem)\w*|['\"]ML-KEM-(?:512|768|1024)['\"]", re.I),
        "draft": re.compile(r"\b\w*kyber\w*", re.I),
        "levels": {"512": 1, "768": 3, "1024": 5},
    },
    "ML-DSA": {
        "standard": "FIPS 204", "purpose": "digital signatures",
        "final": re.compile(r"\b\w*(?:mldsa|ml_dsa)\w*|['\"]ML-DSA-(?:44|65|87)['\"]", re.I),
        "draft": re.compile(r"\b\w*dilithium\w*", re.I),
        "levels": {"44": 2, "65": 3, "87": 5},
    },
    "SLH-DSA": {
        "standard": "FIPS 205", "purpose": "digital signatures (conservative, hash-based)",
        "final": re.compile(r"\b\w*(?:slhdsa|slh_dsa)\w*|['\"]SLH-DSA-[\w-]+['\"]", re.I),
        "draft": re.compile(r"\b\w*sphincs\w*", re.I),
        "levels": {"128": 1, "192": 3, "256": 5},
    },
}
_KEY_ESTABLISHMENT = {"RSA", "ECC", "ECC_MODERN", "DH", "WEAK_KEY_SIZE"}
_SIGNATURES = {"RSA", "ECC", "ECC_MODERN", "DSA", "SHA256_SIGNED", "WEAK_KEY_SIZE"}
_COMMENT = re.compile(r"^\s*(?:#(?!include)|//|/?\*)")


def uses_ml_kem(path: str) -> bool:
    with open(path, encoding="utf-8", errors="ignore") as handle:
        return any(_FAMILIES["ML-KEM"]["final"].search(part) for line in handle if not _COMMENT.match(line) for part in pieces(line))


def assess_pqc_readiness(directory: str, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    from scanner.scan import SKIP_DIRS, _is_test_or_docs_path, _load_ignore, is_library_file

    ignore = _load_ignore(directory)

    evidence: Dict[str, Dict[str, list]] = {f: {"final": [], "draft": []} for f in _FAMILIES}
    parameter_sets: Dict[str, set] = {f: set() for f in _FAMILIES}
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(root, name)
            rel = os.path.relpath(path, directory).replace(os.sep, "/")
            if (os.path.splitext(name)[1].lower() not in _EXTENSIONS or os.path.islink(path)
                    or os.path.getsize(path) > _MAX_BYTES or _is_test_or_docs_path(rel) or is_library_file(rel)
                    or any(fnmatch.fnmatch(rel, pattern) for pattern in ignore)):
                continue
            with open(path, encoding="utf-8", errors="ignore") as handle:
                for number, line in enumerate(handle, 1):
                    if _COMMENT.match(line):
                        continue
                    parts = pieces(line)
                    for family, spec in _FAMILIES.items():
                        for form in ("final", "draft"):
                            match = next((m for m in map(spec[form].search, parts) if m), None)
                            if not match:
                                continue
                            if len(evidence[family][form]) < _MAX_EVIDENCE:
                                evidence[family][form].append(
                                    {"file": rel, "line": number, "match": match.group(0).strip("'\"")})
                            if form == "final":
                                parameter_sets[family] |= {
                                    p for p in spec["levels"] if re.search(rf"(?<!\d){p}(?!\d)", match.group(0))}

    vulnerable = {f.get("vulnerability") for f in findings
                  if f.get("confidence") != "LOW" and not f.get("is_library_file")}
    needs = {"ML-KEM": bool(vulnerable & _KEY_ESTABLISHMENT), "ML-DSA": bool(vulnerable & _SIGNATURES)}
    signatures_covered = any(evidence[f]["final"] for f in ("ML-DSA", "SLH-DSA"))

    algorithms = {}
    for family, spec in _FAMILIES.items():
        needed = needs.get(family, False)
        if evidence[family]["final"]:
            status = "partially_migrated" if needed else "in_use"
        elif evidence[family]["draft"]:
            status = "draft_version"
        elif family == "SLH-DSA":
            status = "optional"
        elif needed:
            status = "covered_by_slh_dsa" if family == "ML-DSA" and signatures_covered else "migration_needed"
        else:
            status = "no_need_detected"
        algorithms[family] = {
            "standard": spec["standard"], "purpose": spec["purpose"], "status": status,
            "note": _NOTES[status],
            "parameter_sets": [{"name": f"{family}-{p}", "nist_category": spec["levels"][p]}
                               for p in sorted(parameter_sets[family], key=int)],
            "evidence": evidence[family]["final"], "draft_evidence": evidence[family]["draft"],
        }
    statuses = {a["status"] for a in algorithms.values()}
    if statuses & {"migration_needed", "draft_version"}:
        overall = "in_progress" if any(evidence[f]["final"] for f in _FAMILIES) else "not_started"
    elif "partially_migrated" in statuses:
        overall = "in_progress"
    else:
        overall = "adopted" if "in_use" in statuses else "no_public_key_crypto_detected"
    return {"overall": overall, "algorithms": algorithms,
            "deadline": "NIST IR 8547: quantum-vulnerable public-key algorithms are deprecated after 2030 "
                        "and disallowed after 2035.",
            "limits": "Based on source patterns. Crypto inside dependencies, cloud services, certificates "
                      "and hardware is not visible here."}


_NOTES = {
    "in_use": "Standardised algorithm found and no vulnerable counterpart detected.",
    "partially_migrated": "Standardised algorithm found, but quantum-vulnerable algorithms are still in use.",
    "draft_version": "Pre-standard version found. It does not interoperate with the final FIPS algorithm; upgrade.",
    "migration_needed": "Quantum-vulnerable algorithms found with no standardised replacement.",
    "covered_by_slh_dsa": "SLH-DSA is in use for signatures, but vulnerable algorithms remain.",
    "optional": "Not required. Consider it for long-lived signatures such as firmware or root keys.",
    "no_need_detected": "No algorithm that this would replace was detected.",
}
