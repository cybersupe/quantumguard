"""TLS endpoint analysis, including real detection of post-quantum key exchange.

Python's ssl module reports the cipher suite, which in TLS 1.3 never names the key
exchange, so looking for "MLKEM" in it can never succeed. Instead we send a ClientHello
offering only post-quantum groups with no key share. A server that supports one must
answer with HelloRetryRequest naming the group; a server that does not refuses.
"""

import datetime
import os
import socket
import ssl
import struct
from typing import Any, Dict, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from core.netguard import connect_public, normalize_domain

PQC_GROUPS = {
    0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x0201: "MLKEM768", 0x0202: "MLKEM1024", 0x0200: "MLKEM512",
}
_HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

STRONG_CIPHERS     = ["AES_256", "AES-256", "AES256", "CHACHA20"]
ACCEPTABLE_CIPHERS = ["AES_128", "AES-128", "AES128"]


class TLSCheckError(Exception):
    """A problem with the target that is safe to show to the user."""


def _extension(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def _probe_hello(host: str) -> bytes:
    name = host.encode()
    groups = b"".join(struct.pack("!H", g) for g in PQC_GROUPS)
    schemes = bytes.fromhex("040305030603080408050806040105010601080708080904090509060401")
    extensions = b"".join([
        _extension(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name),
        _extension(10, struct.pack("!H", len(groups)) + groups),
        _extension(13, struct.pack("!H", len(schemes)) + schemes),
        _extension(43, b"\x02\x03\x04"),        # TLS 1.3 only
        _extension(51, b"\x00\x00"),            # empty key_share: ask for a retry request
    ])
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
            + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _read_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


def _selected_group(hello: bytes) -> Optional[int]:
    """key_share group from a HelloRetryRequest handshake message."""
    if hello[0] != 2 or hello[6:38] != _HRR_RANDOM:
        return None
    position = 39 + hello[38] + 3                 # session id, cipher suite, compression
    end = position + 2 + struct.unpack_from("!H", hello, position)[0]
    position += 2
    while position + 4 <= end:
        kind, length = struct.unpack_from("!HH", hello, position)
        if kind == 51 and length == 2:
            return struct.unpack_from("!H", hello, position + 4)[0]
        position += 4 + length
    return None


def probe_pqc_group(sock: socket.socket, host: str) -> Tuple[str, Optional[str]]:
    """Return ("supported", group) | ("not_supported", None) | ("unknown", None)."""
    try:
        sock.settimeout(10)
        sock.sendall(_probe_hello(host))
        kind, _, length = struct.unpack("!BHH", _read_exact(sock, 5))
        payload = _read_exact(sock, length)
        if kind == 21:
            # handshake_failure, protocol_version, illegal_parameter, insufficient_security
            return ("not_supported", None) if payload[1:2] in (b"\x28", b"\x46", b"\x2f", b"\x47") else ("unknown", None)
        group = _selected_group(payload) if kind == 22 else None
        return ("supported", PQC_GROUPS[group]) if group in PQC_GROUPS else ("unknown", None)
    except (OSError, EOFError, struct.error, IndexError):
        return "unknown", None


def _certificate(der: bytes) -> Tuple[Dict[str, Any], list]:
    cert = x509.load_der_x509_certificate(der)
    key = None
    try:
        key = cert.public_key()
    except Exception:
        pass  # e.g. an ML-DSA key this library version cannot load
    if isinstance(key, rsa.RSAPublicKey):              algorithm = f"RSA-{key.key_size}"
    elif isinstance(key, ec.EllipticCurvePublicKey):   algorithm = f"ECDSA {key.curve.name}"
    elif isinstance(key, ed25519.Ed25519PublicKey):    algorithm = "Ed25519"
    elif isinstance(key, ed448.Ed448PublicKey):        algorithm = "Ed448"
    elif isinstance(key, dsa.DSAPublicKey):            algorithm = f"DSA-{key.key_size}"
    else:                                              algorithm = f"unrecognised ({cert.public_key_algorithm_oid.dotted_string})"

    def common_name(name: x509.Name) -> str:
        found = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return str(found[0].value) if found else ""
    try:
        san_count = len(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        san_count = 0
    days = (cert.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)).days
    issues = []
    if days < 14:   issues.append(f"URGENT: Certificate expires in {days} days")
    elif days < 30: issues.append(f"WARNING: Certificate expires in {days} days")
    return {
        "cert_expires": cert.not_valid_after_utc.strftime("%b %d %H:%M:%S %Y GMT"),
        "days_until_expiry": days, "subject_cn": common_name(cert.subject),
        "issuer_cn": common_name(cert.issuer), "san_count": san_count,
        "public_key": algorithm,
        # ML-DSA / SLH-DSA live under the NIST arc 2.16.840.1.101.3.4.3.17-.31
        "quantum_vulnerable": True if key is not None else None,
    }, issues


def score_tls(version: str, cipher: str, bits: int, pqc: str) -> Dict[str, Any]:
    score, issues, strengths = 0, [], []
    name = (cipher or "").upper()
    if version == "TLSv1.3":
        score += 30; strengths.append("TLS 1.3 — modern and forward-secure")
    elif version == "TLSv1.2":
        score += 20; issues.append("TLS 1.2 — upgrade to TLS 1.3, which post-quantum key exchange requires")
    else:
        issues.append(f"{version} is deprecated — upgrade immediately")
    if any(s in name for s in STRONG_CIPHERS):
        score += 35; strengths.append("Strong symmetric encryption")
    elif any(s in name for s in ACCEPTABLE_CIPHERS):
        score += 20; issues.append("AES-128 — AES-256 preferred for long-term confidentiality")
    elif bits and bits >= 128:
        score += 15; issues.append("AES-256 recommended")
    else:
        issues.append("Weak or unknown cipher")
    forward_secret = version == "TLSv1.3" or "DHE" in name
    if pqc == "supported":
        score += 25; strengths.append("Post-quantum key exchange supported")
    elif forward_secret:
        score += 10
        issues.append("Classical key exchange — traffic recorded today could be decrypted later"
                      if pqc == "not_supported" else "Post-quantum key exchange could not be determined")
    else:
        issues.append("No forward secrecy detected")
    return {"score": min(100, score), "issues": issues, "strengths": strengths, "forward_secret": forward_secret}


def grade_tls(score: int, pqc: str, version: str, issues: list) -> Tuple[str, str, str]:
    if any("deprecated" in i for i in issues) or score < 35:
        return "F", "#dc2626", "Failing — immediate action required"
    if score < 50: return "D", "#dc2626", "Poor — significant weaknesses"
    if score < 65: return "C", "#d97706", "Average — improvements recommended"
    if score < 75: return "B", "#f59e0b", "Good — some improvements recommended"
    if version != "TLSv1.3": return "B", "#f59e0b", "Good — TLS 1.3 upgrade recommended"
    if pqc == "supported": return "A+", "#16a34a", "Excellent — post-quantum key exchange"
    return "A", "#16a34a", "Strong — modern TLS, not yet post-quantum"


def analyze_domain(domain: str) -> Dict[str, Any]:
    host = normalize_domain(domain)
    try:
        context = ssl.create_default_context()
        with connect_public(host, 443) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
            version, cipher, der = tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)
        if version == "TLSv1.3":
            with connect_public(host, 443) as raw:
                pqc, group = probe_pqc_group(raw, host)
        else:
            pqc, group = "not_supported", None    # these groups exist only in TLS 1.3
    except ssl.SSLCertVerificationError as exc:
        raise TLSCheckError(f"The certificate for {host} is not trusted: {exc.verify_message}.")
    except ssl.SSLError:
        raise TLSCheckError("SSL Error")
    except socket.timeout:
        raise TLSCheckError("Connection timed out")
    except OSError:
        raise TLSCheckError(f"Could not connect to {host} on port 443.")

    cipher_name, _, bits = cipher or ("Unknown", "", 0)
    result = score_tls(version, cipher_name, bits, pqc)
    certificate, cert_issues = _certificate(der)
    issues = result["issues"] + cert_issues
    grade, color, description = grade_tls(result["score"], pqc, version, issues)
    safe = pqc == "supported"
    if safe:                    advice = "Key exchange is post-quantum. Next: plan ML-DSA certificates as CAs offer them."
    elif version == "TLSv1.3":  advice = "Enable hybrid X25519MLKEM768 key exchange (for example with OpenSSL 3.5+ or your CDN)."
    else:                       advice = "Upgrade to TLS 1.3 first, then enable hybrid X25519MLKEM768 key exchange."
    explanation = {
        "supported": f"The server supports {group}, so recorded traffic is protected against future decryption.",
        "not_supported": "The server refused every post-quantum key exchange group we offered.",
        "unknown": "The server gave no clear answer to our post-quantum test. This is not a pass or a fail.",
    }[pqc]
    return {
        "domain": host, "tls_version": version, "cipher_suite": cipher_name, "cipher_bits": bits,
        "quantum_safe": safe, "tls_score": result["score"],
        "grade": grade, "grade_color": color, "grade_description": description,
        "pqc_note": None if safe else explanation,
        "grade_breakdown": {"tls_version_score": {"TLSv1.3": 30, "TLSv1.2": 20}.get(version, 0), "quantum_ready": safe},
        "labels": [], "strengths": result["strengths"], "issues": issues,
        "certificate": certificate, "has_forward_secrecy": result["forward_secret"],
        "pqc_key_exchange_status": pqc, "pqc_group": group, "has_pqc_key_exchange": safe,
        "rsa_key_exchange": not result["forward_secret"],
        "authentication_note": f"Certificate key: {certificate['public_key']}. Quantum-vulnerable signatures matter "
                               "once a quantum computer exists; unlike key exchange, they cannot be attacked retroactively."
                               if certificate["quantum_vulnerable"] else f"Certificate key: {certificate['public_key']}.",
        "quantum_explanation": explanation, "nist_recommendation": advice,
        "nist_standard": "ML-KEM — NIST FIPS 203",
        "key_exchange": f"{group} (post-quantum)" if safe else
                        "ECDHE / Forward Secrecy" if result["forward_secret"] else "Static RSA",
    }
