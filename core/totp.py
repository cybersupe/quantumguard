"""Two-step sign-in codes (RFC 6238: SHA-1, 6 digits, 30 seconds, as authenticator apps expect)."""

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from urllib.parse import quote

from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from core import tokens


def _box() -> MultiFernet:
    """Seals with the newest key and still opens what the previous key sealed. See core/tokens.py."""
    return MultiFernet([Fernet(base64.urlsafe_b64encode(HKDF(hashes.SHA256(), 32, None, b"quantumguard totp v1").derive(key.encode())))
                        for key in tokens.keys().values()])


def new_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode()


def seal(secret: str) -> str:
    return _box().encrypt(secret.encode()).decode()


def unseal(sealed: str) -> str:
    return _box().decrypt(sealed.encode()).decode()


def reseal(sealed: str) -> str:
    """The same secret, sealed with the newest key."""
    return _box().rotate(sealed.encode()).decode()


def uri(secret: str, email: str) -> str:
    return f"otpauth://totp/QuantumGuard:{quote(email)}?secret={secret}&issuer=QuantumGuard"


def code_at(secret: str, step: int) -> str:
    # HMAC-SHA-1 is required by RFC 6238 apps and is not weakened by SHA-1 collisions
    digest = hmac.digest(base64.b32decode(secret), struct.pack(">Q", step), "sha1")
    offset = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def matching_step(secret: str, code: str, last_step: int) -> int | None:
    """The time step this code belongs to, or None. A code already used is refused."""
    now = int(time.time()) // 30
    for step in (now, now - 1, now + 1):
        if step > last_step and hmac.compare_digest(code_at(secret, step).encode(), code.encode()):
            return step
    return None


def new_recovery_codes() -> tuple[list[str], list[str]]:
    codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(8)]
    return codes, [recovery_hash(c) for c in codes]


def recovery_hash(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()
