"""Signing keys. JWT_SECRET_KEY signs. JWT_SECRET_KEY_PREVIOUS, if set, is still accepted, so a key can be
replaced without signing everyone out: see docs/KEY-ROTATION.md. Each token names its key in the `kid` header."""

import datetime
import hashlib
import os

import jwt

ALGORITHM, ISSUER = "HS256", "quantumguard"
# Secrets that were published in the repository. They must never be accepted again.
PUBLISHED = {"quantumguard-secret-2026", "CHANGE_THIS_IN_PRODUCTION_USE_ENV_VAR"}


def strong(name: str, required: bool = True) -> str:
    value = os.getenv(name, "")
    if not value and not required:
        return ""
    if len(value) < 32 or value in PUBLISHED:
        raise RuntimeError(f"{name} must be set to a private random value of at least 32 characters")
    return value


def key_id(key: str) -> str:
    return hashlib.sha256(b"quantumguard kid v1|" + key.encode()).hexdigest()[:12]


def keys() -> dict[str, str]:
    """Accepted keys by id, the signing key first."""
    found = [strong("JWT_SECRET_KEY"), strong("JWT_SECRET_KEY_PREVIOUS", required=False)]
    return {key_id(k): k for k in found if k}


def sign(claims: dict, audience: str, lives: datetime.timedelta) -> str:
    kid, key = next(iter(keys().items()))
    now = datetime.datetime.now(datetime.timezone.utc)
    return jwt.encode({**claims, "iss": ISSUER, "aud": audience, "iat": now, "exp": now + lives}, key, algorithm=ALGORITHM, headers={"kid": kid})


def read(token: str, audience: str, need: tuple = ()) -> dict:
    """The claims, or jwt.PyJWTError. Accepts only our algorithm, issuer, purpose and keys."""
    key = keys().get(jwt.get_unverified_header(token).get("kid"))
    if key is None:
        raise jwt.InvalidTokenError("unknown key")
    return jwt.decode(token, key, algorithms=[ALGORITHM], issuer=ISSUER, audience=audience, options={"require": ["exp", "iat", "sub", *need]})
