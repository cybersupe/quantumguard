"""Organisation API keys. Only a SHA-256 digest is stored; the key is shown once.

A plain digest is appropriate because keys carry 256 bits of randomness, so there is
nothing to brute-force (unlike passwords).
"""

import hashlib
import re
import secrets

PREFIX = "qgk_"
_KEY_RE = re.compile(r"^qgk_[A-Za-z0-9_-]{43}$")


def generate() -> tuple[str, str, str]:
    """Return (full key, display prefix, digest)."""
    key = PREFIX + secrets.token_urlsafe(32)
    return key, key[:12], digest(key)


def digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def looks_valid(key: str | None) -> bool:
    return bool(key and _KEY_RE.match(key))
