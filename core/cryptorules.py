"""The rules that turn what a collector saw into findings, and the readiness score.

Collectors report facts. Judging happens here, at the moment someone looks, so a better rule applies at once to
everything already found. Every rule states only what the fact proves. docs/METHODOLOGY.md explains each number."""

import datetime
import re

NOW, LATER = "now", "quantum"
# id: (severity, when, title, what it means, what to do, group in core/standards.py)
RULES = {
    "tls_old": ("HIGH", NOW, "Old TLS versions accepted", "The server accepts SSL 3.0, TLS 1.0 or TLS 1.1. These have known weaknesses and were retired by the IETF.", "Allow only TLS 1.2 and 1.3. First check the logs for old clients that still need them.", "tls"),
    "tls_no_encryption": ("CRITICAL", NOW, "Connections without encryption or identity accepted", "The server accepts cipher suites that do not encrypt, or that do not prove who the server is.", "Remove NULL and anonymous suites from the server's cipher list.", "tls"),
    "tls_broken_cipher": ("HIGH", NOW, "Broken ciphers accepted", "The server accepts RC4, DES, Triple DES or export suites.", "Remove these suites. Keep AES-GCM and ChaCha20-Poly1305 with ECDHE.", "tls"),
    "tls_no_fs": ("MEDIUM", NOW, "No forward secrecy for some clients", "The server accepts plain RSA key exchange. Whoever gets the server's key later can read recorded traffic.", "Allow only ECDHE suites.", "tls"),
    "tls_no_13": ("MEDIUM", LATER, "TLS 1.3 not available", "Post-quantum key exchange exists only in TLS 1.3, so this server cannot use it.", "Update the TLS library or the product, then turn on TLS 1.3.", "kem"),
    "tls_no_pq": ("MEDIUM", LATER, "No post-quantum key exchange", "Traffic recorded today could be read once a large quantum computer exists. The server refused hybrid ML-KEM groups.", "Update to a TLS library with X25519MLKEM768, such as OpenSSL 3.5 or later, and turn it on.", "kem"),
    "ssh_weak": ("HIGH", NOW, "Weak SSH algorithms offered", "The server offers key exchange or signatures with SHA-1, or MD5, DSA, RC4, Triple DES or CBC mode.", "Remove them from KexAlgorithms, HostKeyAlgorithms, Ciphers and MACs in the server's settings.", "tls"),
    "ssh_no_pq": ("MEDIUM", LATER, "SSH without post-quantum key exchange", "Recorded sessions could be read once a large quantum computer exists.", "Update to OpenSSH 9.9 or later, which offers mlkem768x25519-sha256.", "kem"),
    "cert_expired": ("CRITICAL", NOW, "Certificate has expired", "Clients that check certificates refuse this one, or people learn to ignore warnings.", "Replace the certificate, and automate the renewal.", "cert"),
    "cert_soon": ("HIGH", NOW, "Certificate expires within 30 days", "The service will stop working for clients that check certificates.", "Renew it now, and automate the renewal.", "cert"),
    "cert_weak_key": ("HIGH", NOW, "Certificate key too short", "RSA keys under 2048 bits, DSA keys and curves under 224 bits are too weak even today.", "Issue a new certificate with a new key.", "cert"),
    "cert_weak_signature": ("HIGH", NOW, "Certificate signed with MD5 or SHA-1", "Someone could forge a certificate with the same signature.", "Issue a new certificate that uses SHA-256 or better.", "cert"),
    "cert_quantum": ("LOW", LATER, "Certificate uses a classical key", "A large quantum computer could forge signatures of this key. That matters from the day one exists, not for traffic recorded now.", "Keep an inventory and be able to replace certificates quickly. Move to ML-DSA when your certificate authority and clients support it.", "sign"),
    "cert_long": ("MEDIUM", LATER, "Classical certificate valid past 2035", "NIST plans to disallow RSA and elliptic-curve signatures after 2035, and this certificate lasts longer.", "Plan to replace this certificate before 2035. This matters most for root and device certificates.", "sign"),
    "key_exposed": ("HIGH", NOW, "Private key file readable by every user", "Any account on this computer can copy the key.", "Restrict the file to its owner, then replace the key, because it may already have been copied.", "key"),
    "ssh_key_weak": ("HIGH", NOW, "Weak SSH host key", "DSA keys and RSA keys under 2048 bits are too weak even today.", "Make a new Ed25519 or RSA 3072 host key.", "key"),
    "setting_old": ("HIGH", NOW, "Settings turn on old protocols or ciphers", "A settings file or the registry allows SSL 3.0, TLS 1.0, TLS 1.1, RC4 or Triple DES.", "Change the setting, then restart the service.", "tls"),
    "library_no_pq": ("LOW", LATER, "Library too old for post-quantum cryptography", "This version has no ML-KEM. OpenSSL has it from 3.5, OpenSSH from 9.9.", "Plan the update with your operating system vendor. Vendors fix security problems in old versions too, so an old number alone is not a vulnerability.", "old"),
    "cloud_quantum": ("LOW", LATER, "Cloud key uses RSA or elliptic curves", "A large quantum computer could break this key.", "Check whether your provider offers ML-KEM or ML-DSA keys, and plan the change.", "sign"),
    "cloud_no_rotation": ("MEDIUM", NOW, "Cloud encryption key is not rotated", "Automatic rotation is off for this symmetric key.", "Turn on automatic rotation.", "key"),
    "cloud_tls_old": ("HIGH", NOW, "Load balancer policy allows old TLS", "The policy accepts TLS 1.0 or 1.1.", "Choose a policy with TLS 1.2 as the minimum, and 1.3.", "tls"),
}
WEIGHT = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
OLD_TLS = {"SSL 3.0", "TLS 1.0", "TLS 1.1"}
# HMAC-SHA-1 is on by default in OpenSSH and has no known practical attack, so it is not called weak here
_SSH_WEAK = re.compile(r"^ssh-dss|^ssh-rsa$|^arcfour|^3des|-cbc(@|$)|^hmac-md5|^diffie-hellman-.*-sha1$|^gss-.*-sha1-")
_SSH_PQ = re.compile(r"mlkem|sntrup")


def _date(value) -> datetime.datetime | None:
    try:
        at = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return at if at.tzinfo else at.replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def _version(text: str) -> tuple[int, ...]:
    found = re.search(r"(?:\d+:)?(\d+)\.(\d+)", text)
    return (int(found[1]), int(found[2])) if found else ()


def _certificate(d: dict, now: datetime.datetime) -> list[tuple[str, str]]:
    out, ends = [], _date(d.get("not_after"))
    key, bits, signature = str(d.get("key", "")), int(d.get("bits") or 0), str(d.get("signature", ""))
    if ends and ends < now:
        out.append(("cert_expired", f"Expired on {ends:%Y-%m-%d}"))
    elif ends and ends < now + datetime.timedelta(days=30):
        out.append(("cert_soon", f"Expires on {ends:%Y-%m-%d}"))
    if key == "DSA" or key == "RSA" and 0 < bits < 2048 or key == "ECDSA" and 0 < bits < 224:
        out.append(("cert_weak_key", f"{key} {bits}"))
    if re.search(r"MD5|MD2|SHA1|SHA-1", signature) and not d.get("self_signed"):       # nobody relies on a root's own signature
        out.append(("cert_weak_signature", signature))
    if key in ("RSA", "ECDSA", "Ed25519", "DSA"):
        if ends and ends.year > 2035:
            out.append(("cert_long", f"{key}, valid until {ends.year}"))
        else:
            # NIST IR 8547 (final, October 2026) treats every key size alike
            out.append(("cert_quantum", f"{key} {bits}. NIST: deprecated after 2030, disallowed after 2035"))
    return out


def _tls(d: dict) -> list[tuple[str, str]]:
    out, versions, weak = [], d.get("versions", []), set(d.get("weak", []))
    if old := [v for v in versions if v in OLD_TLS]:
        out.append(("tls_old", ", ".join(old)))
    if "none_or_anonymous" in weak:
        out.append(("tls_no_encryption", ""))
    if broken := [n for k, n in (("rc4", "RC4"), ("3des", "Triple DES"), ("export_or_des", "DES or export")) if k in weak]:
        out.append(("tls_broken_cipher", ", ".join(broken)))
    if "no_forward_secrecy" in weak:
        out.append(("tls_no_fs", ""))
    if "TLS 1.3" not in versions:
        if "TLS 1.3" not in d.get("no_clear_answer", []):
            out.append(("tls_no_13", ""))
    elif d.get("post_quantum") == "no":
        out.append(("tls_no_pq", ""))
    return out


def ssh_strength(d: dict) -> str:
    kex = d.get("key_exchange", [])
    return "mlkem" if any("mlkem" in k for k in kex) else "sntrup" if any("sntrup" in k for k in kex) else "no"


def _setting(d: dict) -> list[tuple[str, str]]:
    name, value = str(d.get("name", "")), str(d.get("value", ""))
    shown = f"{name} {value}"[:200]
    if name.startswith("Schannel"):
        return [("setting_old", shown)] if value == "on" and re.search(r"SSL [23]\.0|TLS 1\.[01]\b", name) else []
    low = name.lower()
    if low == "ssl_protocols":
        return [("setting_old", shown)] if re.search(r"(?<![-!])\b(SSLv[23]|TLSv1(\.1)?)(?![.\d])", value) else []
    if low == "sslprotocol":
        words = value.split()
        on = {w.lstrip("+").lower() for w in words if not w.startswith("-")}
        off = {w[1:].lower() for w in words if w.startswith("-")}
        # "all" has meant TLS 1.0 and later in Apache 2.4; SSL 3.0 depends on the build
        old = {"tlsv1", "tlsv1.1"} - off if "all" in on else on & {"sslv3", "tlsv1", "tlsv1.1"}
        return [("setting_old", shown)] if old else []
    if low in ("ssl_ciphers", "sslciphersuite", "ciphers", "cipherstring"):
        parts = re.split(r"[:,\s]+", value)
        return [("setting_old", shown)] if any(re.match(r"(?i)\+?(rc4|3des|des-|arcfour|null|exp|adh|anull)", p) for p in parts) else []
    if low == "minprotocol":
        return [("setting_old", shown)] if value in ("SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1", "None") else []
    if low in ("kexalgorithms", "macs", "hostkeyalgorithms") and not value.startswith("-"):
        return [("ssh_weak", shown)] if any(_SSH_WEAK.search(p.strip("+^ ")) for p in value.split(",")) else []
    return []


def findings(item: dict, now: datetime.datetime | None = None) -> list[dict]:
    """Findings for one item, worst first."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    kind, d = item["kind"], item["data"]
    out: list[tuple[str, str]] = []
    if kind == "tls":
        out = _tls(d)
    elif kind == "certificate":
        out = _certificate(d, now)
    elif kind == "ssh":
        weak = sorted({a for k in ("key_exchange", "host_keys", "ciphers", "macs") for a in d.get(k, []) if _SSH_WEAK.search(a)})
        out = [("ssh_weak", ", ".join(weak)[:200])] if weak else []
        if ssh_strength(d) == "no":
            out.append(("ssh_no_pq", ""))
    elif kind == "key_file" and d.get("readable_by_all"):
        out = [("key_exposed", str(d.get("type", "")))]
    elif kind == "ssh_key" and (d.get("type") == "ssh-dss" or d.get("type") == "ssh-rsa" and 0 < int(d.get("bits") or 0) < 2048):
        out = [("ssh_key_weak", f"{d['type']} {d.get('bits') or ''}".strip())]
    elif kind == "setting":
        out = _setting(d)
    elif kind == "library":
        name, version = str(d.get("name", "")), _version(str(d.get("version", "")))
        if version and (re.match(r"openssl|libssl", name) and "fips" not in name and version < (3, 5) or name.startswith("openssh") and version < (9, 9)):
            out = [("library_no_pq", str(d["version"]))]
    elif kind == "cloud_key" and d.get("enabled"):
        spec = str(d.get("spec", ""))
        if re.search(r"(?i)^(rsa|ec|ecc|sm2)\b|^(rsa|ecc|ec)[_-]", spec):
            out = [("cloud_quantum", spec)]
        elif d.get("rotation") == "off":
            out = [("cloud_no_rotation", "")]
    elif kind == "cloud_certificate":
        named = re.match(r"(?i)(RSA|EC)\D*(\d+)", str(d.get("key", "")))
        out = _certificate({**d, "key": {"RSA": "RSA", "EC": "ECDSA"}[named[1].upper()] if named else "", "bits": int(named[2]) if named else 0}, now)
    elif kind == "cloud_tls":
        policy = str(d.get("policy", ""))
        if policy in ("ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-FS-2018-06", "ELBSecurityPolicy-2015-05") or re.search(r"TLS-1-0|TLS-1-1-|TLS13-1-[01]-|TLS_1_[01]", policy):
            out = [("cloud_tls_old", policy)]
    result = [{"rule": rule, "detail": detail, "severity": RULES[rule][0], "when": RULES[rule][1], "title": RULES[rule][2]} for rule, detail in out]
    return sorted(result, key=lambda f: WEIGHT[f["severity"]])


def readiness(items: list[dict], now: datetime.datetime | None = None) -> dict:
    """The score, with every number it is made of. None when nothing was measured, never a guess.

    40 points  services with no weakness that matters today
    40 points  services that completed a post-quantum key exchange (TLS), or offer ML-KEM (SSH)
    20 points  certificates with a post-quantum signature key. Almost nobody has these yet, so most stop at 80"""
    services = [i for i in items if i["kind"] in ("tls", "ssh")]
    certificates = {i["data"].get("sha256"): i for i in items if i["kind"] == "certificate" and not i["data"].get("ca")}.values()
    clean = [s for s in services if not any(f["when"] == NOW and f["severity"] in ("CRITICAL", "HIGH") for f in findings(s, now))]
    ready = [s for s in services if (s["data"].get("post_quantum") == "negotiated" if s["kind"] == "tls" else ssh_strength(s["data"]) == "mlkem")]
    unknown = [s for s in services if s["kind"] == "tls" and s["data"].get("post_quantum") == "unknown"]
    signed = [c for c in certificates if str(c["data"].get("key", "")).startswith(("ML-DSA", "SLH-DSA"))]
    parts = [{"name": "Safe today", "points": 40, "met": len(clean), "of": len(services), "about": "Services without critical or high findings that matter now"},
             {"name": "Post-quantum key exchange", "points": 40, "met": len(ready), "of": len(services), "about": "TLS services that completed it with us, and SSH services that offer ML-KEM"},
             {"name": "Post-quantum certificates", "points": 20, "met": len(signed), "of": len(certificates), "about": "Certificates with an ML-DSA or SLH-DSA key"}]
    counted = [p for p in parts if p["of"]]
    score = round(100 * sum(p["points"] * p["met"] / p["of"] for p in counted) / sum(p["points"] for p in counted)) if services else None
    return {"score": score, "parts": parts, "unknown": len(unknown)}
