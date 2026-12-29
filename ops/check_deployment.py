"""Checks a deployed site and its API against each other. Reads only: it signs nobody in and changes nothing.

    python ops/check_deployment.py https://staging.quantumguard.site https://api-staging.quantumguard.site staging
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).parent))
from domain_plan import OLD, registered  # noqa: E402


def fetch(url: str, method: str = "GET", headers: dict | None = None):
    request = urllib.request.Request(url, method=method, headers={"User-Agent": "quantumguard-check", **(headers or {})}, data=b"{}" if method == "POST" else None)
    try:
        with urllib.request.urlopen(request, timeout=90) as r:
            return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def same_site(a: str, b: str) -> bool:
    """Browsers send our cookie only between names under one registered domain."""
    a, b = urlsplit(a).hostname or "", urlsplit(b).hostname or ""
    return a == b or registered(a) == registered(b) and registered(a) not in ("onrender.com", "vercel.app", "pages.dev")


def check(site: str, api: str, environment: str) -> list[tuple[str, bool]]:
    site, api, results = site.rstrip("/"), api.rstrip("/"), []
    _, headers, page = fetch(site + "/")
    policy = headers.get("Content-Security-Policy", "")
    connect = (re.search(r"connect-src ([^;]*)", policy) or ["", ""])[1].split()
    # Extra addresses that must not be there: production's for a test site, staging's for the real one
    others = [f"https://api-staging.{registered(urlsplit(api).hostname or '')}"] if environment == "production" else [f"https://{OLD['api']}", *os.getenv("LIVE_APIS", "").split()]
    results += [("the site answers", bool(page)), ("its security policy allows this API", api in connect), ("and not the other environment's API", not set(others) & set(connect)),
                ("scripts from pages are not allowed inline", "unsafe" not in (re.search(r"script-src ([^;]*)", policy) or ["", ""])[1]), ("it cannot be framed", "frame-ancestors 'none'" in policy)]
    status, headers, text = fetch(api + "/health")
    health = json.loads(text) if status == 200 else {}
    results += [("the API is healthy", health.get("status") == "healthy"), ("it uses PostgreSQL", health.get("db") == "postgresql"), (f"it says it is {environment}", health.get("environment") == environment),
                ("it uses the database to keep organizations apart", health.get("tenant_isolation") == "database"),
                ("it can verify post-quantum handshakes", health.get("pqc_handshake_check") == "available"), ("it has the hardening headers", headers.get("X-Content-Type-Options") == "nosniff")]
    preflight = {"Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "x-qg-client"}
    ours, theirs = (fetch(api + "/auth/me", "OPTIONS", {"Origin": o, **preflight})[1].get("Access-Control-Allow-Origin") for o in (site, "https://evil.example"))
    results += [("the API accepts the site", ours == site), ("the API refuses other sites", theirs is None), ("the browser will send the session cookie", same_site(site, api)),
                ("interactive API pages are off", fetch(api + "/docs")[0] == 404 or environment in ("development", "test"))]
    return results


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    found = check(*sys.argv[1:])
    for name, ok in found:
        print(f"{'ok  ' if ok else 'FAIL'}  {name}")
    sys.exit(not all(ok for _, ok in found))
