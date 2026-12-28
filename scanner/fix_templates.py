"""Rule-based remediation text for a finding."""


def fix_template(vuln: str, code: str, replacement: str, severity: str) -> str:
    vu = vuln.upper()
    before = f"# BEFORE:\n{code}\n\n"
    if "RSA" in vu:
        fix = before + "# MIGRATION: Replace with ML-KEM (FIPS 203) for key establishment\n# or ML-DSA (FIPS 204) for digital signatures.\n"
    elif "ECC" in vu or "ECDSA" in vu or "ECDH" in vu:
        fix = before + "# MIGRATION:\n# - ECDH / X25519 key exchange → ML-KEM (NIST FIPS 203), hybrid during transition\n# - ECDSA / Ed25519 signatures → ML-DSA (NIST FIPS 204)\n"
    elif "MD5" in vu:
        fix = before + "# AFTER:\nimport hashlib\nhash_value = hashlib.sha3_256(data).hexdigest()\n\n# Why: MD5 has practical collisions. For passwords use Argon2id instead of a plain hash.\n"
    elif "SHA1" in vu or "SHA-1" in vu:
        fix = before + "# AFTER:\nimport hashlib\nhash_value = hashlib.sha3_256(data).hexdigest()\n\n# Why: SHA-1 has known collisions. For passwords use Argon2id instead of a plain hash.\n"
    elif "DES" in vu:
        fix = before + "# AFTER:\nfrom cryptography.hazmat.primitives.ciphers.aead import AESGCM\nimport os\nkey = AESGCM.generate_key(bit_length=256)\nnonce = os.urandom(12)\nct = AESGCM(key).encrypt(nonce, plaintext, None)\n"
    elif "RC4" in vu:
        fix = before + "# AFTER:\nfrom cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\nimport os\nkey = ChaCha20Poly1305.generate_key()\nnonce = os.urandom(12)\nct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)\n"
    else:
        fix = before + f"# RECOMMENDED FIX: {replacement}\n# SEVERITY: {severity}\n# See NIST FIPS 203/204/205 for migration guidance.\n"
    return fix
