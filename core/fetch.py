"""Small HTTPS requests to addresses that a customer typed. The address is resolved once, must be public, and is then
used for the connection itself, so a second DNS answer cannot lead inside our network. Redirects are not followed."""

import http.client
import json
import os
import ssl
from urllib.parse import urlencode, urlsplit

from core.netguard import BlockedTarget, connect_public, normalize_domain

MOST = 1_000_000
# Only for tests and development: lets http://127.0.0.1 stand in for a company's sign-in server
LOCAL = os.getenv("SSO_ALLOW_LOCAL") == "true" and os.getenv("ENVIRONMENT") in ("development", "test")


class FetchError(Exception):
    pass


def send(url: str, body: str, headers: dict) -> dict:
    """POST JSON. Any 2xx answer is success; an empty one is an empty object."""
    return ask_json(url, None, {"Content-Type": "application/json", **headers}, body)


def ask_json(url: str, form: dict | None = None, headers: dict | None = None, text_body: str | None = None) -> dict:
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    sent = {"Accept": "application/json", "User-Agent": "QuantumGuard", **(headers or {})}
    body = urlencode(form) if form is not None else text_body.encode() if text_body is not None else None
    if form is not None:
        sent["Content-Type"] = "application/x-www-form-urlencoded"
    if parts.username or parts.password:
        raise BlockedTarget("Enter an address without a user name")
    try:
        if LOCAL and parts.scheme == "http" and parts.hostname == "127.0.0.1":
            conn = http.client.HTTPConnection("127.0.0.1", parts.port, timeout=10)
        else:
            if parts.scheme != "https" or parts.port not in (None, 443):
                raise BlockedTarget("Enter an https:// address")
            host = normalize_domain(parts.hostname or "")
            conn = http.client.HTTPSConnection(host, timeout=10)
            conn.sock = ssl.create_default_context().wrap_socket(connect_public(host, 443), server_hostname=host)
        try:
            conn.request("POST" if body is not None else "GET", path, body, sent)
            answer = conn.getresponse()
            text = answer.read(MOST + 1)
        finally:
            conn.close()
        if answer.status // 100 != 2 or text_body is None and answer.status != 200 or len(text) > MOST:
            raise FetchError(f"HTTP {answer.status}")
        if text_body is not None and not text.strip():
            return {}
        found = json.loads(text)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if isinstance(exc, BlockedTarget):
            raise
        raise FetchError(type(exc).__name__) from None
    if not isinstance(found, dict):
        raise FetchError("not an object")
    return found
