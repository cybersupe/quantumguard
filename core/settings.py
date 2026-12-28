"""Refuses to start with settings that would be unsafe where this server runs.

ENVIRONMENT is production (the default), staging, development or test. Staging follows every production rule and
adds its own: nothing in it may point at production.
"""

import os

ENVIRONMENTS = ("production", "staging", "development", "test")
PRODUCTION_SITES = ("https://quantumguard.site", "https://www.quantumguard.site", "https://quantumguard-one.vercel.app")


class UnsafeSettings(RuntimeError):
    pass


def environment() -> str:
    name = os.getenv("ENVIRONMENT", "production")
    if name not in ENVIRONMENTS:
        raise UnsafeSettings(f"ENVIRONMENT must be one of: {', '.join(ENVIRONMENTS)}")
    return name


def check(origins: list, site: str) -> str:
    name = environment()
    if name in ("development", "test"):
        return name
    if not os.getenv("DATABASE_URL"):
        raise UnsafeSettings(f"DATABASE_URL is required in {name}. Without it accounts would be lost at every restart.")
    if any(not o.startswith("https://") or "*" in o for o in origins) or not site.startswith("https://"):
        raise UnsafeSettings("CORS_ORIGINS and FRONTEND_URL must be exact https:// addresses")
    if name == "staging":
        if not os.getenv("CORS_ORIGINS") or not os.getenv("FRONTEND_URL"):
            raise UnsafeSettings("Staging must set its own CORS_ORIGINS and FRONTEND_URL")
        if {*origins, site.rstrip("/")} & {*PRODUCTION_SITES}:
            raise UnsafeSettings("Staging must not accept the production site")
        if "_live_" in os.getenv("STRIPE_SECRET_KEY", "") or os.getenv("ZOHO_REFRESH_TOKEN"):
            raise UnsafeSettings("Staging must not hold live payment or e-mail credentials")
    return name


def claim_database(cur, name: str) -> None:
    """The first server to use a database marks it. A server of another environment then refuses to touch it."""
    cur.execute("INSERT INTO deployment (only_row, environment) VALUES (TRUE, %s) ON CONFLICT DO NOTHING", (name,))
    cur.execute("SELECT environment FROM deployment")
    owner = cur.fetchone()[0]
    if owner != name:
        raise UnsafeSettings(f"This database belongs to {owner}, but this server is {name}")
