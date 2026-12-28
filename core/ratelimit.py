"""Client identification for rate limiting."""

import ipaddress
import os

from starlette.requests import Request

# "free" is the signed-in beta allowance. Lower it with QUOTA_FREE when paid plans return.
DAILY_SCANS = {
    "anonymous": int(os.getenv("QUOTA_ANONYMOUS", "10")),
    "free": int(os.getenv("QUOTA_FREE", "100")),
    "pro": int(os.getenv("QUOTA_PRO", "1000")),
    "enterprise": int(os.getenv("QUOTA_ENTERPRISE", "5000")),
}


def client_ip(request: Request) -> str:
    """Real client address.

    X-Forwarded-For is attacker-controlled except for the entries our own proxies
    append, so only the entry TRUSTED_PROXY_HOPS from the right is believed.
    With the default of 0 the header is ignored.
    """
    peer = request.client.host if request.client else "unknown"
    # Render serves every site through Cloudflare, which sets this header itself and rejects
    # requests that arrive with a forged one. RENDER is set by the platform.
    if os.getenv("RENDER"):
        try:
            return str(ipaddress.ip_address(request.headers.get("cf-connecting-ip", "").strip()))
        except ValueError:
            pass
    hops = int(os.getenv("TRUSTED_PROXY_HOPS", "0"))
    if hops <= 0:
        return peer
    chain = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
    if len(chain) < hops:
        return peer
    try:
        return str(ipaddress.ip_address(chain[-hops]))
    except ValueError:
        return peer


def daily_quota(key: str) -> str:
    """slowapi limit provider. Key format: '<plan>|<identity>'."""
    return f"{DAILY_SCANS.get(key.split('|', 1)[0], DAILY_SCANS['free'])}/day"
