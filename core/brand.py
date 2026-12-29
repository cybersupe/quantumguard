"""Names and addresses that change with the domain or the company. Nothing else in the service may spell them out.

Set them in the environment. During a move to a new domain both sites work at once: list every site in CORS_ORIGINS and
put the main one in FRONTEND_URL. See docs/DOMAIN-MOVE.md."""

import os
from urllib.parse import urlsplit


def _list(value: str) -> list[str]:
    return [v.strip().rstrip("/") for v in value.split(",") if v.strip()]


DEFAULT_SITE = "https://quantumguard.site"
SITE = (os.getenv("FRONTEND_URL") or DEFAULT_SITE).rstrip("/")
SITES = _list(os.getenv("CORS_ORIGINS") or f"{DEFAULT_SITE},https://www.quantumguard.site,https://quantumguard-one.vercel.app")
# Sites that staging must never accept
LIVE_SITES = _list(os.getenv("LIVE_SITES", "")) or [DEFAULT_SITE, "https://www.quantumguard.site", "https://quantumguard-one.vercel.app"]
# Where browsers reach this service. Needed for company sign-in, whose answer comes back here. Several during a move
API_URLS = _list(os.getenv("PUBLIC_API_URLS", "https://api.quantumguard.site"))

PRODUCT = "QuantumGuard"
BRAND = os.getenv("BRAND_NAME", "MANGSRI Technologies")
COMPANY = os.getenv("COMPANY_NAME", "Mangsri QuantumGuard LLC")
PLACE = os.getenv("COMPANY_PLACE", "Montgomery, Alabama")
MAIL_DOMAIN = os.getenv("MAIL_DOMAIN") or urlsplit(DEFAULT_SITE).hostname
SUPPORT = os.getenv("SUPPORT_ADDRESS") or f"support@{MAIL_DOMAIN}"        # shown to people. SUPPORT_EMAIL is who gets told


def site_for(request) -> str:
    """The site this person is using now, if it is one of ours. Otherwise the main one."""
    origin = (request.headers.get("origin") or "").rstrip("/")
    return origin if origin in SITES else SITE
