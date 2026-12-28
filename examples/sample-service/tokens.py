import hashlib
import hmac

import jwt
from argon2 import PasswordHasher
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

passwords = PasswordHasher()


def access_token(claims, key):
    return jwt.encode(claims, key, algorithm="ES256")


def seal(key, nonce, data):
    return AESGCM(key).encrypt(nonce, data, None)


def webhook_signature(secret, body):
    return hmac.new(secret, body, hashlib.sha256).hexdigest()
