"""QG-09: staging has production's rules, its own database and its own credentials."""

import os
import subprocess
import sys
import uuid
from pathlib import Path

import psycopg2
import pytest

from tests.conftest import TEST_DB, needs_db

ROOT = Path(__file__).parent.parent
STAGING = {"ENVIRONMENT": "staging", "DATABASE_URL": "postgresql://x", "CORS_ORIGINS": "https://staging.quantumguard.site", "FRONTEND_URL": "https://staging.quantumguard.site"}


def start(**env):
    """Start the API's code in a new process with only these settings."""
    base = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "VIRTUAL_ENV")}
    code = "import api\nfrom core import sessions\napi.init_db() if api.DATABASE_URL.startswith('postgresql://postgres') else None\nprint('started', api.ENVIRONMENT, sessions.COOKIE, api.app.docs_url, api._cookie('t'))"
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env={**base, "JWT_SECRET_KEY": "k" * 40, **env}, capture_output=True, text=True)
    return r.stdout + r.stderr


def test_staging_starts_with_production_rules():
    out, live = start(**STAGING), start(DATABASE_URL="postgresql://x")
    assert "started staging __Host-qg_session None" in out and "started production __Host-qg_session None" in live
    assert out.split("None ")[1] == live.split("None ")[1] and "Secure" in out                # the same cookie rules


@pytest.mark.parametrize("change,why", [
    ({"DATABASE_URL": ""}, "DATABASE_URL is required"), ({"CORS_ORIGINS": ""}, "its own CORS_ORIGINS"), ({"FRONTEND_URL": ""}, "must set its own CORS_ORIGINS and FRONTEND_URL"),
    ({"CORS_ORIGINS": "https://staging.quantumguard.site,https://quantumguard.site"}, "production site"), ({"CORS_ORIGINS": "*"}, "exact https"),
    ({"CORS_ORIGINS": "http://staging.quantumguard.site"}, "exact https"), ({"STRIPE_SECRET_KEY": "sk_" + "live_x"}, "live payment"), ({"ZOHO_REFRESH_TOKEN": "x"}, "live payment or e-mail"),
    ({"ENVIRONMENT": "stagng"}, "must be one of"), ({"JWT_SECRET_KEY": "short"}, "at least 32")])
def test_unsafe_staging_does_not_start(change, why):
    out = start(**{**STAGING, **change})
    assert "started" not in out and why in out


def test_production_never_runs_on_memory():
    assert "DATABASE_URL is required in production" in start()
    assert "started development" in start(ENVIRONMENT="development")


@needs_db
def test_staging_refuses_the_production_database():
    name, server = f"env_{uuid.uuid4().hex[:8]}", TEST_DB.rsplit("/", 1)[0]
    admin = psycopg2.connect(TEST_DB)
    admin.autocommit = True
    try:
        admin.cursor().execute(f"CREATE DATABASE {name}")
        url = f"{server}/{name}"
        assert "started production" in start(DATABASE_URL=url)
        assert "belongs to production, but this server is staging" in start(**{**STAGING, "DATABASE_URL": url})
        assert "started production" in start(DATABASE_URL=url)
    finally:
        admin.cursor().execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        admin.close()
