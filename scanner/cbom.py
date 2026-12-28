"""CBOM export: Cryptography Bill of Materials in CycloneDX 1.6.

cryptographic-asset components were introduced in CycloneDX 1.6; the earlier 1.4 output
used them anyway and did not validate. tests/test_scanner.py validates this output
against the official schema.
"""

import datetime
import uuid
from typing import Any, Dict, List, Optional

# vulnerability -> (name, primitive, functions, NIST quantum security category, status, replacement)
_AFTER_2030 = "deprecated after 2030, disallowed after 2035 (NIST IR 8547)"
ALGORITHMS = {
    "RSA":           ("RSA", "pke", ["keygen", "encrypt", "sign"], 0, _AFTER_2030, "ML-KEM (FIPS 203) / ML-DSA (FIPS 204)"),
    "WEAK_KEY_SIZE": ("RSA (short key)", "pke", ["keygen"], 0, "disallowed", "ML-KEM (FIPS 203) / ML-DSA (FIPS 204)"),
    "ECC":           ("ECDSA/ECDH", "signature", ["keygen", "sign", "other"], 0, _AFTER_2030, "ML-DSA (FIPS 204) / ML-KEM (FIPS 203)"),
    "ECC_MODERN":    ("Curve25519/Curve448", "key-agree", ["keygen", "sign", "other"], 0, _AFTER_2030, "Hybrid X25519MLKEM768 / ML-DSA (FIPS 204)"),
    "DH":            ("Diffie-Hellman", "key-agree", ["keygen", "other"], 0, _AFTER_2030, "ML-KEM (FIPS 203)"),
    "DSA":           ("DSA", "signature", ["keygen", "sign"], 0, "legacy verification only (FIPS 186-5)", "ML-DSA (FIPS 204)"),
    "SHA256_SIGNED": ("SHA-256 with classical signature", "signature", ["sign"], 0, _AFTER_2030, "ML-DSA (FIPS 204)"),
    "MD5":           ("MD5", "hash", ["digest"], 0, "broken", "SHA-256 or SHA3-256"),
    "MD4":           ("MD4", "hash", ["digest"], 0, "broken", "SHA-256 or SHA3-256"),
    "SHA1":          ("SHA-1", "hash", ["digest"], 0, "disallowed after 2030", "SHA-256 or SHA3-256"),
    "RC4":           ("RC4", "stream-cipher", ["encrypt", "decrypt"], 0, "broken", "AES-256-GCM"),
    "DES":           ("DES/3DES", "block-cipher", ["encrypt", "decrypt"], 0, "disallowed", "AES-256-GCM"),
    "BLOWFISH":      ("Blowfish", "block-cipher", ["encrypt", "decrypt"], 0, "not approved", "AES-256-GCM"),
    "RC2":           ("RC2", "block-cipher", ["encrypt", "decrypt"], 0, "not approved", "AES-256-GCM"),
    "IDEA":          ("IDEA", "block-cipher", ["encrypt", "decrypt"], 0, "not approved", "AES-256-GCM"),
    "MD2":           ("MD2", "hash", ["digest"], 0, "broken", "SHA-256 or SHA3-256"),
    "ECB_MODE":      ("Block cipher in ECB mode", "block-cipher", ["encrypt", "decrypt"], 0, "unsafe mode", "AES-256-GCM"),
}
_PQC = {"ML-KEM": ("kem", ["keygen", "encapsulate", "decapsulate"]),
        "ML-DSA": ("signature", ["keygen", "sign", "verify"]),
        "SLH-DSA": ("signature", ["keygen", "sign", "verify"])}


def _prop(name: str, value: Any) -> Dict[str, str]:
    return {"name": name, "value": str(value)}


def _algorithm(ref: str, name: str, primitive: str, functions: List[str], level: int,
               places: List[tuple], properties: List[dict], parameter_set: Optional[str] = None) -> Dict[str, Any]:
    details = {"primitive": primitive, "cryptoFunctions": functions, "nistQuantumSecurityLevel": level}
    if parameter_set:
        details["parameterSetIdentifier"] = parameter_set
    return {
        "type": "cryptographic-asset", "bom-ref": ref, "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": details},
        "evidence": {"occurrences": [{"location": file, "line": line} for file, line in sorted(set(places))]},
        "properties": properties,
    }


def generate_cbom(findings: list, repo: str = "", score: int = 0, readiness: Optional[dict] = None,
                  accepted: Optional[list] = None, coverage: Optional[dict] = None) -> dict:
    """Build the CBOM from scan_directory() findings and assess_pqc_readiness() output."""
    app_ref = "scanned-application"
    grouped: Dict[str, list] = {}
    for finding in findings:
        grouped.setdefault(finding.get("vulnerability", ""), []).append(finding)

    components, refs = [], {}
    for vuln, items in sorted(grouped.items()):
        places = [(f.get("file", "unknown"), int(f.get("line") or 0)) for f in items]
        ref = f"crypto:{vuln.lower()}"
        if vuln == "WEAK_TLS":
            components.append({
                "type": "cryptographic-asset", "bom-ref": ref, "name": "TLS (weak configuration)",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
                "evidence": {"occurrences": [{"location": f, "line": n} for f, n in sorted(set(places))]},
            })
        elif vuln in ALGORITHMS:
            name, primitive, functions, level, status, replacement = ALGORITHMS[vuln]
            components.append(_algorithm(ref, name, primitive, functions, level, places, [
                _prop("quantumguard:nist-status", status), _prop("quantumguard:replacement", replacement),
                _prop("quantumguard:occurrences", len(items))]))
        else:
            continue    # secrets, RNG and JWT checks are risks, not cryptographic assets
        refs[vuln] = ref

    for family, details in ((readiness or {}).get("algorithms") or {}).items():
        if not details["evidence"]:
            continue
        primitive, functions = _PQC[family]
        places = [(e["file"], e["line"]) for e in details["evidence"]]
        for params in details["parameter_sets"] or [{"name": family, "nist_category": None}]:
            level = params["nist_category"]
            component = _algorithm(f"crypto:{params['name'].lower()}", params["name"], primitive, functions,
                                   level or 0, places, [_prop("quantumguard:nist-status", f"approved ({details['standard']})")],
                                   params["name"].removeprefix(family).lstrip("-") or None)
            if level is None:   # parameter set not visible in the code: do not guess a level
                del component["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]
            components.append(component)

    from scanner.inventory import ACCEPTED
    for entry in accepted or []:
        primitive, functions = ACCEPTED[entry["name"]][:2]
        places = [(p["file"], p["line"]) for p in entry["places"]]
        ref = f"crypto:{entry['name'].lower().replace(' ', '-')}"
        if primitive == "protocol":
            components.append({
                "type": "cryptographic-asset", "bom-ref": ref, "name": entry["name"],
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.3"}},
                "evidence": {"occurrences": [{"location": f, "line": n} for f, n in sorted(set(places))]}})
            continue
        component = _algorithm(ref, entry["name"], primitive, functions, 0, places,
                               [_prop("quantumguard:standard", entry["standard"] or "none"), _prop("quantumguard:occurrences", entry["count"])])
        del component["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]   # key size not visible
        components.append(component)

    vulnerabilities = [{
        "bom-ref": f"finding-{index}", "id": f.get("vulnerability", "UNKNOWN"),
        "source": {"name": "QuantumGuard", "url": "https://quantumguard.site"},
        "ratings": [{"severity": f.get("severity", "MEDIUM").lower(), "method": "other"}],
        "description": f.get("risk_explanation", ""),
        "recommendation": f.get("recommended_fix") or f.get("replacement") or "",
        "affects": [{"ref": refs.get(f.get("vulnerability"), app_ref)}],
        "properties": [_prop("quantumguard:file", f.get("file", "unknown")), _prop("quantumguard:line", f.get("line", 0)),
                       _prop("quantumguard:confidence", f.get("confidence", "MEDIUM").lower())],
    } for index, f in enumerate(findings, 1) if f.get("confidence") != "LOW"]

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "QuantumGuard", "version": "4.0.0",
                                      "supplier": {"name": "Mangsri QuantumGuard LLC"}}]},
            "component": {"type": "application", "name": repo or "scanned-repository", "bom-ref": app_ref},
            "properties": [_prop("quantumguard:score", score), _prop("quantumguard:total_findings", len(findings)),
                           _prop("quantumguard:complete", "unknown" if coverage is None else "yes" if coverage.get("complete") else "no"),
                           _prop("quantumguard:files-not-read", (coverage or {}).get("skipped_count", 0))],
        },
        "components": components, "vulnerabilities": vulnerabilities,
    }
