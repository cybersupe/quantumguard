"""Cryptography that is in use and currently acceptable.

Findings list what to replace. A cryptographic inventory also needs the rest, so that a reader can
tell "uses AES-GCM" from "we found nothing". Matches are uses our rules recognise, not a full list.
"""

import fnmatch
import os
import re
from typing import Any, Dict, List

from scanner.lines import pieces

_E = {".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".java", ".go", ".rs", ".c", ".cpp", ".cc", ".h", ".hpp"}

# name -> (kind for CycloneDX, functions, NIST quantum security category, standard, pattern)
ACCEPTED = {
    "AES-GCM": ("ae", ["encrypt", "decrypt"], None, "FIPS 197, SP 800-38D",
                r"\bAESGCM\b|AES\.MODE_GCM|modes\.GCM\s*\(|aes-(?:128|192|256)-gcm|AES/GCM|cipher\.NewGCM|Aes(?:128|256)Gcm|EVP_aes_(?:128|192|256)_gcm|['\"]AES-GCM['\"]"),
    "ChaCha20-Poly1305": ("ae", ["encrypt", "decrypt"], None, "RFC 8439", r"\bChaCha20_?Poly1305\b|chacha20-poly1305|chacha20poly1305\.New"),
    "SHA-2": ("hash", ["digest"], None, "FIPS 180-4",
              r"hashlib\.sha(?:224|256|384|512)\b|hashes\.SHA(?:224|256|384|512)\s*\(|create(?:Hash|Hmac)\s*\(\s*['\"]sha(?:224|256|384|512)['\"]|['\"]SHA-(?:256|384|512)['\"]|\bsha(?:256|512)\.(?:New|Sum\d*)\b|\bSha(?:256|384|512)::new|\bSHA(?:256|384|512)(?:_Init)?\s*\(|EVP_sha(?:256|384|512)"),
    "SHA-3": ("hash", ["digest"], None, "FIPS 202", r"hashlib\.sha3_\d+|hashes\.SHA3_\d+|\bSHA3-\d+|\bsha3\.(?:New|Sum)\d+|\bSha3_\d+::new|EVP_sha3_\d+"),
    "HMAC": ("mac", ["tag"], None, "FIPS 198-1", r"\bhmac\.(?:new|digest|New)\s*\(|\bcreateHmac\s*\(|\bHmacSHA(?:256|384|512)\b|\bHMAC\s*\("),
    "Argon2": ("kdf", ["keyderive"], None, "RFC 9106", r"\bargon2\b|\bPasswordHasher\s*\("),
    "bcrypt": ("kdf", ["keyderive"], None, "", r"\bbcrypt\b"),
    "scrypt": ("kdf", ["keyderive"], None, "RFC 7914", r"\bscrypt(?:Sync)?\s*\(|\bScrypt\s*\("),
    "PBKDF2": ("kdf", ["keyderive"], None, "SP 800-132", r"\bpbkdf2(?:_hmac|Sync)?\s*\(|\bPBKDF2(?:HMAC|WithHmac\w+)\b"),
    "TLS 1.3 required": ("protocol", [], None, "RFC 8446", r"TLSVersion\.TLSv1_3|tls\.VersionTLS13|minVersion['\"]?\s*:\s*['\"]TLSv1\.3|TLS1_3_VERSION"),
}
_COMPILED = {name: re.compile(spec[4]) for name, spec in ACCEPTED.items()}
_COMMENT = re.compile(r"^\s*(?:#(?!include)|//|/?\*)")
_MAX_PLACES = 50


def accepted_algorithms(directory: str) -> List[Dict[str, Any]]:
    from scanner.scan import SKIP_DIRS, _is_test_or_docs_path, _load_ignore, is_library_file

    ignore, found = _load_ignore(directory), {}
    for root, dirs, files in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            path = os.path.join(root, name)
            rel = os.path.relpath(path, directory).replace(os.sep, "/")
            if (os.path.splitext(name)[1].lower() not in _E or os.path.islink(path) or os.path.getsize(path) > 1024 * 1024
                    or _is_test_or_docs_path(rel) or is_library_file(rel) or any(fnmatch.fnmatch(rel, p) for p in ignore)):
                continue
            with open(path, encoding="utf-8", errors="ignore") as handle:
                for number, line in enumerate(handle, 1):
                    if _COMMENT.match(line):
                        continue
                    parts = pieces(line)
                    for algorithm, pattern in _COMPILED.items():
                        if any(pattern.search(part) for part in parts):
                            entry = found.setdefault(algorithm, {"name": algorithm, "standard": ACCEPTED[algorithm][3], "count": 0, "places": []})
                            entry["count"] += 1
                            if len(entry["places"]) < _MAX_PLACES:
                                entry["places"].append({"file": rel, "line": number})
    return sorted(found.values(), key=lambda e: -e["count"])
