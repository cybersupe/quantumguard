# ============================================================
# QuantumGuard — Vulnerability Patterns v2.5
# Copyright (c) 2026 Pavansudheer Payyavula / MANGSRI
# Licensed under AGPL v3 — github.com/cybersupe/quantumguard
# Standards: NIST FIPS 203, FIPS 204, FIPS 205
# ============================================================
#
# v2.5 changes vs v2.4:
#   FIX-1  ECC: removed x25519/curve25519 — these are NOT quantum-broken
#           in the same way (used in hybrid PQC, not classical ECDSA/ECDH).
#           Flagging them as CRITICAL was a factual error that would mislead users.
#   FIX-2  HARDCODED_SECRET: tightened regex to require non-trivial values.
#           Previous pattern matched "password = 'required'" in validation schemas.
#   FIX-3  WEAK_RANDOM: removed generic rand() and mt_rand() — these fire
#           constantly in non-crypto code (e.g. UI animations, test data).
#           Context gate in scan.py handles this already.
#   FIX-4  SHA256_SIGNED: a bare RS256/ES256 is too noisy; it is matched only as a chosen algorithm.
#   FIX-5  Go/Rust/C patterns: removed overly broad patterns that match
#           variable names containing "key" (e.g. map keys, config keys).
#   FIX-6  Added SEVERITY_SCORE at bottom (required by scan.py import).
# ============================================================

import re

_STRING = re.compile(r"\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^'\\\\]|\\\\.)*'|`(?:[^`\\\\]|\\\\.)*`")


def mask_prose(line: str) -> str:
    """Blank string literals that are sentences, so a message mentioning "RC4" is not a use
    of RC4. Literals without spaces ('secp256k1', "RC4") are kept: they select algorithms."""
    return _STRING.sub(lambda m: '""' if " " in m.group(0).strip("\"'` ") else m.group(0), line)


VULNERABLE_PATTERNS = {

    # ── RSA ──────────────────────────────────────────────────
    "RSA": {
        "severity": "CRITICAL",
        "replacement": "ML-KEM (FIPS 203)",
        "patterns": [
            r"\bRSA\.construct\s*\(",
            r"\brsa\.RSA(?:Private|Public)(?:Key|Numbers)\b",
            r"\brsa\.newkeys\s*\(",
            r"\bpadding\.(?:OAEP|PSS|PKCS1v15)\s*\(",
            r"\bRSAKey\.(?:generate|from_private_key\w*)\s*\(",
            r"\bTYPE_RSA\b",
            r"['\"]ssh-rsa['\"]",
            r"(?:KeyPairGenerator|Cipher|KeyFactory|Signature)\.getInstance\s*\(\s*['\"]RSA",
            r"\brsa\.(?:Encrypt|Decrypt|Sign|Verify)(?:OAEP|PSS|PKCS1v15)\s*\(",
            r"\bx509\.(?:Parse|Marshal)PKCS1P(?:rivate|ublic)Key\s*\(",
            r"\bRsa::(?:generate|private_key|public_key|from_)\w*",
            r"\bPKey::from_rsa\s*\(",
            # Python — PyCryptodome
            r"RSA\.generate\s*\(",
            r"RSA\.import_key\s*\(",
            r"RSA\.export_key\s*\(",
            r"PKCS1_OAEP",
            r"PKCS1_v1_5",
            r"from\s+Crypto\.PublicKey\s+import\s+RSA",
            # Python — cryptography library
            r"from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+rsa",
            r"rsa\.generate_private_key\s*\(",
            # JavaScript / Node.js
            r"generateKeyPairSync\s*\(\s*['\"]rsa['\"]",
            r"crypto\.publicEncrypt\s*\(",
            r"crypto\.privateDecrypt\s*\(",
            r"new\s+NodeRSA\s*\(",
            r"forge\.pki\.rsa\.",
            # Java
            r"KeyPairGenerator\.getInstance\s*\(\s*['\"]RSA['\"]",
            r"(?:Cipher|KeyFactory)\.getInstance\s*\(\s*['\"]RSA\b",
            r"RSAPublicKeySpec",
            r"RSAPrivateKeySpec",
            # Go
            r"rsa\.GenerateKey\s*\(",
            r"rsa\.EncryptPKCS1v15\s*\(",
            r"rsa\.DecryptPKCS1v15\s*\(",
            r"rsa\.SignPKCS1v15\s*\(",
            # Rust
            r"RsaPrivateKey::new\s*\(",
            r"Pkcs1v15Encrypt",
            r"Pkcs1v15Sign",
            # Ruby
            r"OpenSSL::PKey::RSA\.new",
        ],
    },

    # ── ECC ──────────────────────────────────────────────────
    # Classical ECDSA/ECDH curves. X25519/Ed25519 and relatives are ECC_MODERN below.
    "ECC": {
        "severity": "CRITICAL",
        "replacement": "ML-DSA (FIPS 204) for signatures, ML-KEM (FIPS 203) for key exchange",
        "patterns": [
            r"\bec\.(?:EllipticCurve\w+|derive_private_key|BrainpoolP\w+)",
            r"\bECKey\.(?:generate|from_\w+)\s*\(",
            r"Key(?:Factory|Agreement)\.getInstance\s*\(\s*['\"]EC(?:DH|MQV)?['\"]",
            r"\becdsa\.(?:Sign|Verify)ASN1\s*\(",
            r"\bx509\.(?:Parse|Marshal)ECPrivateKey\s*\(",
            r"\bEcKey::(?:generate|from_)\w*",
            r"\bPKey::from_ec_key\s*\(",
            r"\b(?:p256|p384|p521|k256)::(?:ecdsa|ecdh|SecretKey|PublicKey)\b",
            # Python — cryptography library
            r"from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+ec\b",
            r"ec\.generate_private_key\s*\(",
            r"ec\.SECP256R1\b",
            r"ec\.SECP384R1\b",
            r"ec\.SECP521R1\b",
            r"ec\.SECP256K1\b",
            # Python — PyCryptodome
            r"from\s+Crypto\.PublicKey\s+import\s+ECC",
            r"ECC\.generate\s*\(",
            # JavaScript / Node.js
            r"createECDH\s*\(",
            r"generateKeyPairSync\s*\(\s*['\"]ec['\"]",
            r"elliptic\.ec\s*\(",
            r"secp256k1",
            r"prime256v1",
            r"brainpool",
            # Specific ECDSA/ECDH references
            r"\bECDSA\b",
            r"\bECDH\b(?!\.X25519)",
            r"\becdh\.P(?:256|384|521)\s*\(",
            # Java
            r"KeyPairGenerator\.getInstance\s*\(\s*['\"]EC['\"]",
            r"ECPublicKeySpec",
            r"ECPrivateKeySpec",
            # Go
            r"elliptic\.P256\s*\(",
            r"elliptic\.P384\s*\(",
            r"elliptic\.P521\s*\(",
            r"ecdsa\.GenerateKey\s*\(",
            r"ecdsa\.Sign\s*\(",
            r"ecdsa\.Verify\s*\(",
            # Rust
            r"p256::SecretKey",
            r"p384::SecretKey",
            r"k256::SecretKey",
            r"ecdsa::SigningKey",
            # Ruby
            r"OpenSSL::PKey::EC\.new",
        ],
    },

    # ── Curve25519 / Curve448 family ─────────────────────────
    # No classical weakness, but Shor's algorithm breaks every elliptic curve, and the
    # final NIST IR 8547 (October 2026) gives them the same 2030/2035 dates as P-256.
    # scan.py lowers confidence when the file also uses ML-KEM (hybrid key exchange).
    "ECC_MODERN": {
        "severity": "HIGH",
        "replacement": "Hybrid X25519MLKEM768 for key exchange (ML-KEM, FIPS 203); ML-DSA (FIPS 204) for signatures",
        "patterns": [
            r"(?:Key(?:Agreement|Factory)|Signature)\.getInstance\s*\(\s*['\"](?:X25519|X448|XDH|Ed25519|Ed448|EdDSA)['\"]",
            r"\balgorithms?['\"]?\s*[=:]\s*[\[(]?\s*['\"]EdDSA['\"]",
            r"\bEVP_PKEY_CTX_new_from_name\s*\([^,]+,\s*['\"](?:X|ED)(?:25519|448)['\"]",
            r"\b(?:X25519|X448|Ed25519|Ed448)(?:PrivateKey|PublicKey)\b",
            r"nacl\.(?:public|signing)\b",
            r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\(",
            r"\becdh\.X25519\s*\(",
            r"\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\(",
            r"\b(?:x25519_dalek|ed25519_dalek)\b",
            r"KeyPairGenerator\.getInstance\s*\(\s*['\"](?:X25519|X448|XDH|Ed25519|Ed448|EdDSA)['\"]",
            r"\bEVP_PKEY_(?:X25519|X448|ED25519|ED448)\b",
            r"\bcrypto_(?:box|sign|kx|scalarmult)(?:_keypair|_seed_keypair|_detached|_base|_easy)?\s*\(",
        ],
    },

    # ── Diffie-Hellman ───────────────────────────────────────
    "DH": {
        "severity": "HIGH",
        "replacement": "ML-KEM (FIPS 203)",
        "patterns": [
            r"\bdh\.DH(?:Private|Public|Parameter)\w+",
            r"\bDh::(?:get_|from_|generate)\w*",
            r"\bDHE\b",
            r"DiffieHellman",
            r"from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+dh\b",
            r"dh\.generate_parameters\s*\(",
            r"getDiffieHellman\s*\(",
            r"createDiffieHellman\s*\(",
            r"Key(?:PairGenerator|Agreement|Factory)\.getInstance\s*\(\s*['\"]DH['\"]",
            r"DHPublicKeySpec",
            r"DHPrivateKeySpec",
            r"javax\.crypto\.interfaces\.DHKey",
        ],
    },

    # ── DSA ──────────────────────────────────────────────────
    "DSA": {
        "severity": "HIGH",
        "replacement": "ML-DSA (FIPS 204) for signatures, ML-KEM (FIPS 203) for key exchange",
        "patterns": [
            r"from\s+Crypto\.PublicKey\s+import\s+DSA",
            r"from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+dsa\b",
            r"\bdsa\.generate_private_key\s*\(",
            r"DSAKey",
            r"\bDSS\.",
            r"KeyPairGenerator\.getInstance\s*\(\s*['\"]DSA['\"]",
            r"generateKeyPairSync\s*\(\s*['\"]dsa['\"]",
            r"java\.security\.interfaces\.DSAKey",
            r"\bdsa\.GenerateKey\s*\(",
            r"\bdsa\.Sign\s*\(",
        ],
    },

    # ── MD5 ──────────────────────────────────────────────────
    "MD5": {
        "severity": "MEDIUM",
        "replacement": "SHA-256 or SHA3-256",
        "patterns": [
            r"\bgetMd5Digest\s*\(",
            r"MessageDigest\.getInstance\s*\(\s*['\"]md5['\"]",
            r"\bhashlib\.md5\b",
            r"\bhashlib\.new\s*\(\s*['\"]md5['\"]",
            r"\bhmac\.new\s*\(.*['\"]md5['\"]",
            r"\bhashes\.MD5\s*\(",
            r"\bMD5\.new\s*\(",
            r"\bMac\.getInstance\s*\(\s*['\"]HmacMD5['\"]",
            r"\bhmac\.New\s*\(\s*md5\.New\b",
            r"hashlib\.md5\s*\(",
            r"\bMD5\s*\(\s*\)",
            r"\bnew\s+MD5\s*\(",
            r"createHash\s*\(\s*['\"]md5['\"]",
            r"DigestUtils\.md5",
            r"MessageDigest\.getInstance\s*\(\s*['\"]MD5['\"]",
            r"Digest::MD5",
            r"\bmd5sum\b",
            r"\bmd5_hex\b",
            r"crypto\.createHash\s*\(\s*['\"]md5['\"]",
            r"OpenSSL::Digest::MD5",
            r"md5\.New\s*\(\s*\)",
            r"\bmd5\.Sum\s*\(",
            r"md5::compute\s*\(",
            r"\bMd5::new\s*\(",
        ],
    },

    # ── SHA-1 ─────────────────────────────────────────────────
    "SHA1": {
        "severity": "MEDIUM",
        "replacement": "SHA-256 or SHA3-256",
        "patterns": [
            r"\bgetSha1?Digest\s*\(",
            r"\bDigestUtils\.sha(?:Hex)?\s*\(",
            r"\bhashlib\.sha1\b",
            r"\bhashlib\.new\s*\(\s*['\"]sha-?1['\"]",
            r"\bhmac\.new\s*\(.*['\"]sha-?1['\"]",
            r"\bhashes\.SHA1\s*\(",
            r"\bSHA1?\.new\s*\(",
            r"\bMac\.getInstance\s*\(\s*['\"]HmacSHA-?1['\"]",
            r"\bhmac\.New\s*\(\s*sha1\.New\b",
            r"MessageDigest\.getInstance\s*\(\s*['\"]SHA1?['\"]",
            r"hashlib\.sha1\s*\(",
            r"\bSHA1\s*\(\s*\)",
            r"\bnew\s+SHA1\s*\(",
            r"createHash\s*\(\s*['\"]sha1['\"]",
            r"DigestUtils\.sha1",
            r"MessageDigest\.getInstance\s*\(\s*['\"]SHA-1['\"]",
            r"Digest::SHA1",
            r"\bsha1sum\b",
            r"\bsha1_hex\b",
            r"crypto\.createHash\s*\(\s*['\"]sha1['\"]",
            r"OpenSSL::Digest::SHA1",
            r"sha1\.New\s*\(\s*\)",
            r"\bsha1\.Sum\s*\(",
            r"sha1::Sha1",
            r"\bSha1::new\s*\(",
        ],
    },

    # ── SHA-256 with asymmetric signing ───────────────────────
    # FIX-4: a bare RS256/ES256/PS256 also appears in docs, so only a selected algorithm matches.
    "SHA256_SIGNED": {
        "severity": "MEDIUM",
        "replacement": "ML-DSA (FIPS 204). SHA-256 is fine; the RSA/ECDSA/DSA signature is what quantum computers break",
        "patterns": [
            r"sha256WithRSAEncryption",
            r"SHA(?:1|224|256|384|512)with(?:RSA|ECDSA|DSA)\b",
            # JWT signature algorithms, only where a call or option selects one
            r"\balgorithms?['\"]?\s*[=:]\s*[\[(]?\s*['\"](?:RS|PS|ES)(?:256|384|512)['\"]",
        ],
    },

    # ── RC4 ──────────────────────────────────────────────────
    "RC4": {
        "severity": "CRITICAL",
        "replacement": "AES-256-GCM or ChaCha20-Poly1305",
        "patterns": [
            r"\balgorithms\.ARC4\s*\(",
            r"\bRC4\b",
            r"\bARC4\b",
            r"\barc4\b",
            r"(?:Cipher|KeyGenerator)\.getInstance\s*\(\s*['\"](?:RC4|ARCFOUR)['\"]",
            r"from\s+Crypto\.Cipher\s+import\s+ARC4",
            r"crypto\.createCipheriv\s*\(\s*['\"]rc4['\"]",
            r"rc4\.NewCipher\s*\(",
            r"\bRc4::new\s*\(",
        ],
    },

    # ── DES / 3DES ───────────────────────────────────────────
    "DES": {
        "severity": "CRITICAL",
        "replacement": "AES-256-GCM or ChaCha20-Poly1305",
        "patterns": [
            r"\balgorithms\.TripleDES\s*\(",
            r"\b3DES\b",
            r"\bTripleDES\b",
            r"\bDESede\b",
            r"from\s+Crypto\.Cipher\s+import\s+DES\b",
            r"DES3\.new\s*\(",
            r"DES\.new\s*\(",
            r"(?:Cipher|KeyGenerator|SecretKeyFactory)\.getInstance\s*\(\s*['\"]DES",
            r"crypto\.createCipheriv\s*\(\s*['\"]des",
            r"OpenSSL::Cipher::DES",
            r"des\.NewCipher\s*\(",
            r"des\.NewTripleDESCipher\s*\(",
            r"\bDes::new\s*\(",
            r"\bTdesEde3::new\s*\(",
        ],
    },

    # ── ECB mode ─────────────────────────────────────────────
    "ECB_MODE": {
        "severity": "HIGH",
        "replacement": "AES-256-GCM or ChaCha20-Poly1305",
        "patterns": [
            r"\bmodes\.ECB\s*\(",
            r"Cipher\.getInstance\s*\(\s*['\"]AES['\"]\s*[,)]",
            r"AES\.MODE_ECB",
            r"DES\.MODE_ECB",
            r"Cipher\.getInstance\s*\(\s*['\"](?!RSA)[^'\"]+/ECB",   # "ECB" is a dummy name in RSA/ECB/...
            r"mode\s*=\s*['\"]?ECB['\"]?",
            r"AES/ECB",
            r"createCipheriv\s*\(\s*['\"]aes-\d+-ecb['\"]",
        ],
    },

    # ── Weak TLS ─────────────────────────────────────────────
    "WEAK_TLS": {
        "severity": "HIGH",
        "replacement": "TLS 1.3 minimum",
        "patterns": [
            r"SSLContext\.getInstance\s*\(\s*['\"](?:SSL(?:v[23])?|TLSv1(?:\.[01])?)['\"]",
            r"\bjdk\.tls\.client\.protocols['\"].*\b(?:TLS1|TLSv1(?:\.[01])?|SSLv3)(?![.\d])",
            r"\bNoopHostnameVerifier\b|\bALLOW_ALL_HOSTNAME_VERIFIER\b|\bTrustAllStrategy\b",
            r"\bssl\.CERT_NONE\b",
            r"\bTLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)\b",
            r"\bcheck_hostname\s*=\s*False\b",
            r"\bssl\._create_unverified_context\b",
            r"ssl\.PROTOCOL_SSLv2\b",
            r"ssl\.PROTOCOL_SSLv3\b",
            r"ssl\.PROTOCOL_TLSv1\b",
            r"ssl\.PROTOCOL_TLSv1_1\b",
            r"\bSSLv2\b",
            r"\bSSLv3\b",
            r"\bTLSv1\b(?!\.2|\.3)",
            r"\bTLSv1\.1\b",
            r"secureProtocol.*SSLv",
            r"minVersion.*TLSv1\b(?!\.2|\.3)",
            r"TLS_RSA_WITH",
            r"tls\.VersionTLS10\b",
            r"tls\.VersionTLS11\b",
            r"tls\.VersionSSL30\b",
            r"ProtocolVersion::SSLv3",
            r"ProtocolVersion::TLSv1_0",
            r"ProtocolVersion::TLSv1_1",
            r"SSL_OP_NO_TLSv1_2",
            r"rejectUnauthorized\s*:\s*false",
            r"\.(?:get|post|put|patch|delete|head|options|request|Session|Client|AsyncClient)\(.*\bverify\s*=\s*False",
            r"\b(?:SSLv2|SSLv3|TLSv1|TLSv1_1)_METHOD\b",
            r"\bcert_reqs\s*=\s*(?:ssl\.CERT_NONE|['\"](?:CERT_)?NONE['\"])",
        ],
    },

    # ── Weak key size ─────────────────────────────────────────
    "WEAK_KEY_SIZE": {
        "severity": "HIGH",
        "replacement": "RSA-3072 or larger now, then ML-KEM (FIPS 203) / ML-DSA (FIPS 204)",
        "patterns": [
            r"RSA\.generate\s*\(\s*(?:512|768|1024)\s*\)",
            r"generate_private_key\s*\([^)]*key_size\s*=\s*(?:512|768|1024)\b",
            r"rsa\.GenerateKey\s*\([^,]+,\s*(?:512|768|1024)\s*\)",
            r"RsaPrivateKey::new\s*\([^,]+,\s*(?:512|768|1024)\s*\)",
        ],
    },

    # ── Hardcoded secrets ─────────────────────────────────────
    # FIX-2: Tightened to require non-trivial values.
    # Previous patterns matched error messages, docs, and placeholder strings.
    # Now requires: at least 12 chars, not common placeholder words,
    # and only in assignment context (=, :) not in strings/comments.
    "HARDCODED_SECRET": {
        "severity": "HIGH",
        "replacement": "Use environment variables or a secret manager (AWS Secrets Manager, HashiCorp Vault)",
        "patterns": [
            # Private key PEM blocks — always flag, these are unambiguous
            r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+)?PRIVATE\s+KEY-----",
            # AWS credentials — very specific, low false positive
            r"(?i)aws_secret_access_key\s*=\s*['\"][A-Za-z0-9/+=]{20,}['\"]",
            # JWT secrets with sufficient length (avoid matching "secret": "required")
            r"(?i)(?:jwt_secret|jwt_key|app_secret|signing_key|SECRET_KEY)\s*=\s*['\"][^'\"]{16,}['\"]",
            # API keys with typical format (long alphanumeric)
            r"(?i)api_key\s*[:=]\s*['\"][A-Za-z0-9_\-]{20,}['\"]",
            # Private key variable with long value
            r"(?i)private_key\s*=\s*['\"][^'\"]{20,}['\"]",
        ],
    },

    # ── Weak random ───────────────────────────────────────────
    # FIX-3: Removed rand() and mt_rand() — these fire constantly in
    # non-crypto PHP/C code. The crypto-context gate in scan.py handles
    # the remaining cases. Kept only the most unambiguous ones.
    "WEAK_RANDOM": {
        "severity": "MEDIUM",
        "replacement": "secrets module (Python) or crypto.getRandomValues() (JS)",
        "patterns": [
            r"random\.random\s*\(\s*\)",
            r"random\.randint\s*\(",
            r"random\.choice\s*\(",
            r"random\.randrange\s*\(",
            r"Math\.random\s*\(\s*\)",
            r"\bnew\s+Random\s*\(\s*\)",
            r"java\.util\.Random\b",
            # Go — math/rand (not crypto/rand)
            r'"math/rand"',
            r"\brand\.Intn\s*\(",
            r"\brand\.Float",
            # Rust — non-crypto RNG
            r"rand::thread_rng\s*\(\s*\)",
            r"\bSmallRng\b",
        ],
    },

    # ── JWT none algorithm ────────────────────────────────────
    "JWT_NONE_ALG": {
        "severity": "CRITICAL",
        "replacement": "Verify every signature against an explicit list of allowed algorithms; never allow none",
        "patterns": [
            r"\bParseUnverified\s*\(",
            r"\bSigningMethodNone\b|\bUnsafeAllowNoneSignatureType\b",
            r"\bAlgorithm\.none\s*\(",
            r"algorithm\s*=\s*['\"]none['\"]",
            r"algorithms\s*=\s*\[['\"]none['\"]",
            r"jwt\.decode\([^)]*verify\s*=\s*False",
            r"verify_signature.*False",
            r"options\s*=\s*\{[^}]*\"verify_signature\"\s*:\s*False",
        ],
    },

    # ── Blowfish ─────────────────────────────────────────────
    "BLOWFISH": {
        "severity": "HIGH",
        "replacement": "AES-256-GCM",
        "patterns": [
            r"\bBlowfish\b",
            r"\bblowfish\b",
            r"Cipher\.getInstance\s*\(\s*['\"]Blowfish['\"]",
            r"from\s+Crypto\.Cipher\s+import\s+Blowfish",
            r"golang\.org/x/crypto/blowfish",
            r"blowfish::Blowfish",
        ],
    },

    # ── Older ciphers and hashes, by the names libraries use ─
    "RC2": {
        "severity": "HIGH",
        "replacement": "AES-256-GCM",
        "patterns": [
            r"(?:Cipher|KeyGenerator|SecretKeyFactory)\.getInstance\s*\(\s*['\"](?:RC2|ARC2)\b",
            r"\bARC2\.new\s*\(", r"\bEVP_rc2_\w+\s*\(", r"['\"]rc2-(?:cbc|ecb|cfb|ofb|40|64)\b",
        ],
    },
    "IDEA": {
        "severity": "MEDIUM",
        "replacement": "AES-256-GCM",
        "patterns": [
            r"(?:Cipher|KeyGenerator|SecretKeyFactory)\.getInstance\s*\(\s*['\"]IDEA\b",
            r"\balgorithms\.IDEA\s*\(", r"\bEVP_idea_\w+\s*\(", r"['\"]idea-(?:cbc|ecb|cfb|ofb)\b",
        ],
    },
    "MD2": {
        "severity": "CRITICAL",
        "replacement": "SHA-256 or SHA3-256",
        "patterns": [
            r"(?:MessageDigest|Signature|Mac)\.getInstance\s*\(\s*['\"](?:Hmac)?MD2(?:with\w+)?['\"]",
            r"\bMD2\.new\s*\(", r"\bEVP_md2\s*\(", r"\bDigestUtils\.md2(?:Hex)?\s*\(",
        ],
    },

    # ── MD4 ──────────────────────────────────────────────────
    "MD4": {
        "severity": "CRITICAL",
        "replacement": "SHA-256 or SHA3-256",
        "patterns": [
            r"\bMD4\b",
            r"\bmd4\b",
            r"MessageDigest\.getInstance\s*\(\s*['\"]MD4['\"]",
        ],
    },

    # ── Go-specific patterns ──────────────────────────────────
    # FIX-5: Removed overly broad patterns.
    "RSA_GO": {
        "patterns": [
            r"rsa\.GenerateKey\s*\(",
            r"rsa\.EncryptPKCS1v15\s*\(",
            r"rsa\.SignPKCS1v15\s*\(",
        ],
        "severity": "CRITICAL",
        "replacement": "crypto/mlkem (Go 1.24+) — ML-KEM (FIPS 203)",
    },
    "ECC_GO": {
        "patterns": [
            r"elliptic\.P256\s*\(\s*\)",
            r"elliptic\.P384\s*\(\s*\)",
            r"ecdsa\.GenerateKey\s*\(",
        ],
        "severity": "CRITICAL",
        "replacement": "ML-DSA (FIPS 204) for signatures, ML-KEM (FIPS 203) for key exchange",
    },
    "MD5_GO": {
        "patterns": [r"md5\.New\s*\(\s*\)", r"\bmd5\.Sum\s*\("],
        "severity": "MEDIUM",
        "replacement": "crypto/sha3 — SHA3-256",
    },
    "SHA1_GO": {
        "patterns": [r"sha1\.New\s*\(\s*\)", r"\bsha1\.Sum\s*\("],
        "severity": "MEDIUM",
        "replacement": "crypto/sha3 — SHA3-256",
    },
    "DES_GO": {
        "patterns": [r"des\.NewCipher\s*\(", r"des\.NewTripleDESCipher\s*\("],
        "severity": "CRITICAL",
        "replacement": "crypto/aes — AES-256-GCM",
    },
    "WEAK_TLS_GO": {
        "patterns": [
            r"tls\.VersionTLS10\b",
            r"tls\.VersionTLS11\b",
            r"InsecureSkipVerify\s*:\s*true",
        ],
        "severity": "HIGH",
        "replacement": "tls.VersionTLS13 minimum",
    },

    # ── Rust-specific patterns ────────────────────────────────
    "RSA_RUST": {
        "patterns": [
            r"RsaPrivateKey::new\s*\(",
            r"Pkcs1v15Encrypt",
        ],
        "severity": "CRITICAL",
        "replacement": "ml-kem crate — ML-KEM (FIPS 203)",
    },
    "MD5_RUST": {
        "patterns": [r"md5::compute\s*\(", r"\bMd5::new\s*\("],
        "severity": "MEDIUM",
        "replacement": "sha3 crate — SHA3-256",
    },
    "SHA1_RUST": {
        "patterns": [r"sha1::Sha1", r"\bSha1::new\s*\("],
        "severity": "MEDIUM",
        "replacement": "sha3 crate — SHA3-256",
    },
    "WEAK_TLS_RUST": {
        "patterns": [
            r"danger_accept_invalid_certs\s*\(\s*true\s*\)",
        ],
        "severity": "HIGH",
        "replacement": "rustls with TLS 1.3 only",
    },
    "ECC_RUST": {
        "patterns": [
            r"p256::SecretKey",
            r"k256::SecretKey",
            r"ecdsa::SigningKey",
        ],
        "severity": "CRITICAL",
        "replacement": "ml-dsa crate — ML-DSA (FIPS 204)",
    },

    # ── C / C++ patterns ─────────────────────────────────────
    # FIX-5: Removed "unsigned char key[]" — matches any byte array named key.
    "RSA_C": {
        "patterns": [
            r"\bmbedtls_rsa_\w+\s*\(",
            r"\bPEM_(?:read|write)_(?:bio_)?RSA\w*\s*\(",
            r"\bRSA_(?:sign|verify|new|public_decrypt|private_encrypt)\s*\(",
            r"\bEVP_PKEY_CTX_new_from_name\s*\([^,]+,\s*['\"]RSA",
            r"RSA_generate_key(?:_ex)?\s*\(",
            r"\bEVP_RSA_gen\s*\(",
            r"RSA_public_encrypt\s*\(",
            r"RSA_private_decrypt\s*\(",
            r"EVP_PKEY_RSA\b",
        ],
        "severity": "CRITICAL",
        "replacement": "OpenSSL 3.5+ or liboqs — ML-KEM (FIPS 203)",
    },
    "ECC_C": {
        "patterns": [
            r"\bECDH_compute_key\s*\(",
            r"\bEVP_PKEY_EC\b",
            r"\bmbedtls_(?:ecdsa|ecdh|ecp)_\w+\s*\(",
            r"\bEC_KEY_(?:new|generate_key)\s*\(",
            r"\bEVP_PKEY_CTX_new_from_name\s*\([^,]+,\s*['\"]EC['\"]",
            r"EC_KEY_new_by_curve_name\s*\(",
            r"ECDSA_sign\s*\(",
            r"ECDSA_verify\s*\(",
            r"EC_GROUP_new\s*\(",
            r"\bEVP_EC_gen\s*\(",
        ],
        "severity": "CRITICAL",
        "replacement": "OpenSSL 3.5+ or liboqs — ML-DSA (FIPS 204)",
    },
    "DH_C": {
        "patterns": [r"\bDH_(?:new|generate_key|compute_key|get_2048_256)\s*\(", r"\bEVP_PKEY_DHX?\b"],
        "severity": "HIGH",
        "replacement": "OpenSSL 3.5+ or liboqs — ML-KEM (FIPS 203)",
    },
    "ECB_MODE_C": {
        "patterns": [r"\bEVP_\w+_ecb\s*\(", r"\bAES_ecb_encrypt\s*\("],
        "severity": "HIGH",
        "replacement": "EVP_aes_256_gcm() from OpenSSL",
    },
    "MD5_C": {
        "patterns": [
            r"\bmbedtls_md5\w*\s*\(",
            r"MD5_Init\s*\(",
            r"MD5_Update\s*\(",
            r"MD5_Final\s*\(",
            r"EVP_md5\s*\(\s*\)",
            r"\bMD5\s*\(\s*\w",
        ],
        "severity": "MEDIUM",
        "replacement": "SHA3_256 from OpenSSL 3.x",
    },
    "SHA1_C": {
        "patterns": [
            r"\bmbedtls_sha1\w*\s*\(",
            r"SHA1_Init\s*\(",
            r"SHA1_Update\s*\(",
            r"SHA1_Final\s*\(",
            r"EVP_sha1\s*\(\s*\)",
            r"\bSHA1\s*\(\s*\w",
        ],
        "severity": "MEDIUM",
        "replacement": "EVP_sha3_256() from OpenSSL 3.x",
    },
    "DES_C": {
        "patterns": [
            r"DES_set_key\s*\(",
            r"DES_ecb_encrypt\s*\(",
            r"EVP_des_\w",
            r"EVP_des_ede3",
        ],
        "severity": "CRITICAL",
        "replacement": "EVP_aes_256_gcm() from OpenSSL",
    },
    "RC4_C": {
        "patterns": [
            r"RC4_set_key\s*\(",
            r"\bRC4\s*\(",
            r"EVP_rc4\s*\(\s*\)",
        ],
        "severity": "CRITICAL",
        "replacement": "EVP_aes_256_gcm() from OpenSSL",
    },
    "WEAK_SSL_C": {
        "patterns": [
            r"\bSSL_VERIFY_NONE\b",
            r"\bTLS1_(?:1_)?VERSION\b",
            r"\bSSL3_VERSION\b",
            r"SSLv2_method\s*\(\s*\)",
            r"SSLv3_method\s*\(\s*\)",
            r"TLSv1_method\s*\(\s*\)",
            r"SSL_OP_NO_TLSv1_2\b",
        ],
        "severity": "HIGH",
        "replacement": "TLS_method() with TLS_MIN_VERSION = TLS1_3_VERSION",
    },
    "RAND_C": {
        "patterns": [
            r"\brand\s*\(\s*\)",
            r"\bsrand\s*\(",
        ],
        "severity": "MEDIUM",
        "replacement": "RAND_bytes() from OpenSSL for cryptographic randomness",
    },
}


# ── Severity scores for calculate_score() ────────────────────
SEVERITY_SCORE = {
    "CRITICAL": 10,
    "HIGH":     6,
    "MEDIUM":   3,
    "LOW":      1,
}
