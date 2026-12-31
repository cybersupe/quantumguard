# ============================================================
# QuantumGuard — FastAPI Backend v4.0.0
# Copyright (c) 2026 Pavansudheer Payyavula / MANGSRI
# Licensed under AGPL v3 — github.com/cybersupe/quantumguard
# Standards: NIST FIPS 203, FIPS 204, FIPS 205
# ============================================================
# v2.6.1  ZIP path traversal, SSRF guard, psycopg2 fix
# v2.6.2  Friendly errors, partial results on timeout, plan rate limits
# v2.7.0  Org/team multi-tenancy (organizations + org_members tables)
# v2.8.0  Dependency scanner — POST /scan-dependencies
#         Parses requirements.txt, package.json, go.mod, pom.xml,
#         Cargo.toml, Gemfile and flags quantum-vulnerable libraries
# ============================================================

import os
import io
import re
import hmac
import time
import uuid
import shutil
import zipfile
import logging
import datetime
import tempfile
import threading
import requests

from contextlib import contextmanager
from contextvars import ContextVar

from typing import Optional

import psycopg2
import psycopg2.extras
from psycopg2.pool import ThreadedConnectionPool

from fastapi import BackgroundTasks, FastAPI, HTTPException, Header, Query, UploadFile, File, Request, Depends
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

import jwt
from passlib.context import CryptContext

import json

from core import brand, keys as org_keys, settings, tokens
from core.archive import UnsafeArchive, safe_extract
from core.netguard import BlockedTarget, parse_github_url
from core.ratelimit import DAILY_SCANS, client_ip, daily_quota
from core import limitstore  # noqa: F401  (registers quantumguard-db://)
from core.rbac import ASSIGNABLE_ROLES, Perm, can

try:
    import stripe
except ImportError:
    stripe = None  # noqa: N816

from scanner.scan import (
    scan_directory, calculate_score, check_crypto_agility,
    generate_score_explanation, generate_scan_summary,
)

from core.migrations import migrate
from scanner.fix_templates import fix_template
from scanner.inventory import accepted_algorithms
from scanner.pqc_readiness import assess_pqc_readiness
from scanner.tls_analyzer import analyze_domain as _analyze_tls_domain, TLSCheckError, can_verify
from scanner.dependency_scanner import (
    scan_dependencies,
    generate_dependency_score_explanation,
    generate_dependency_summary,
)

try:
    from scanner.cbom import generate_cbom
except ImportError:
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from scanner.cbom import generate_cbom

try:
    from scanner.unified_risk_engine import calculate_unified_quantum_risk
except ImportError:
    calculate_unified_quantum_risk = None

# ── Firebase Admin ────────────────────────────────────────────
# _firebase_auth:  Google sign-in tokens can be verified (needs only the project id)
# _firebase_ready: they can also be checked for revoked or disabled accounts (needs the service account)
_firebase_ready = False
_firebase_auth = False
try:
    import firebase_admin
    from firebase_admin import auth as fb_auth, credentials as fb_credentials
    _sdk_json = os.getenv("FIREBASE_ADMIN_SDK_JSON")
    _project = os.getenv("FIREBASE_PROJECT_ID")
    if _sdk_json:
        if not firebase_admin._apps:
            firebase_admin.initialize_app(fb_credentials.Certificate(json.loads(_sdk_json)))
        _firebase_ready = _firebase_auth = True
    elif _project:
        if not firebase_admin._apps:
            firebase_admin.initialize_app(options={"projectId": _project})
        _firebase_auth = True
except Exception as _exc:
    logging.getLogger("quantumguard").error("Firebase init failed: %s", type(_exc).__name__)


# ============================================================
# LOGGING — scrub tokens from all log lines
# ============================================================

class TokenScrubFilter(logging.Filter):
    PATTERNS = [
        (re.compile(r'ghp_[A-Za-z0-9]{36}'),       '[GH_TOKEN_REDACTED]'),
        (re.compile(r'github_pat_[A-Za-z0-9_]+'),   '[GH_TOKEN_REDACTED]'),
        (re.compile(r'x-token:[^@\s]+'),             'x-token:[REDACTED]'),
        (re.compile(r'Bearer [A-Za-z0-9\-_\.]+'),   'Bearer [REDACTED]'),
        (re.compile(r'password["\s:=]+[^\s,}"]+',
                    re.IGNORECASE),                  'password:[REDACTED]'),
        (re.compile(r'postgresql://[^\s]+'),         'postgresql://[REDACTED]'),
    ]
    def filter(self, record):
        msg = str(record.getMessage())
        for pattern, replacement in self.PATTERNS:
            msg = pattern.sub(replacement, msg)
        record.msg  = msg
        record.args = ()
        return True

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("quantumguard")
logger.addFilter(TokenScrubFilter())


# ============================================================
# CONFIG
# ============================================================

MAX_ZIP_SIZE = 10 * 1024 * 1024
MAX_REPO_ZIP = 40 * 1024 * 1024
MAX_JSON_BODY = 256 * 1024
DATABASE_URL = os.getenv("DATABASE_URL", "")

_require_secret = tokens.strong
tokens.keys()               # refuse to start without a proper signing key

# POST /scan reads the server's own disk, so it is off unless the operator names one
# directory it may read. Only then is API_KEY needed.
LOCAL_SCAN_ROOT = os.getenv("LOCAL_SCAN_ROOT", "")
API_KEY = _require_secret("API_KEY") if LOCAL_SCAN_ROOT else ""

if stripe is not None:
    stripe.api_key = os.getenv("STRIPE_SECRET_KEY", "")
STRIPE_WEBHOOK_SECRET = os.getenv("STRIPE_WEBHOOK_SECRET", "")
# Off during the free beta: no new checkouts. Existing subscribers can still manage and cancel.
BILLING_ENABLED       = os.getenv("BILLING_ENABLED", "false").lower() == "true"
STRIPE_PRO_PRICE_ID   = os.getenv("STRIPE_PRO_PRICE_ID", "")
FRONTEND_URL, CORS_ORIGINS = brand.SITE, brand.SITES
ENVIRONMENT = settings.check(CORS_ORIGINS, FRONTEND_URL)


# ============================================================
# FRIENDLY ERROR MESSAGES
# ============================================================

FRIENDLY_ERRORS = {
    "Could not download repo":         "We couldn't download that repository. Make sure it's public, or add a GitHub token for private repos.",
    "Repo too large":                  "That repository is too large to scan (max 50MB). Try uploading a ZIP of just the source files.",
    "Repo ZIP too large":              "That repository is too large to scan (max 40 MB compressed). Try a smaller repo or upload a ZIP of just the relevant files.",
    "Invalid GitHub URL":              "That doesn't look like a valid GitHub URL. Use: https://github.com/username/repo",
    "Only GitHub URLs allowed":        "Only GitHub URLs are supported.",
    "URL resolves to a private":       "That URL points to an internal address and was blocked for security.",
    "Only ZIP files allowed":          "Please upload a .zip file.",
    "ZIP too large":                   "Your ZIP file is too large. Max 10MB. Try compressing just the source files.",
    "Invalid ZIP":                     "That file doesn't appear to be a valid ZIP. Try re-zipping your project.",
    "ZIP contains unsafe path":        "That ZIP file contains unsafe paths and was blocked for security.",
    "ZIP contains path traversal":     "That ZIP file contains unsafe paths and was blocked for security.",
    "Email already registered":        "That email is already registered. Try logging in instead.",
    "Invalid email or password":       "Incorrect email or password. Please try again.",
    "Password must be at least":       "Your password must be at least 8 characters long.",
    "Authentication required":         "Please sign in to use this feature.",
    "Invalid or expired token":        "Your session has expired. Please sign in again.",
    "unified_risk_engine.py not found":"The unified risk engine is not available. Try the Scanner or TLS Analyzer instead.",
    "Directory not found":             "That directory path was not found on the server.",
    "SSL Error":                       "Could not establish a secure connection to that domain. Check it supports HTTPS.",
    "Cannot resolve":                  "Could not find that domain. Check the spelling and try again.",
    "Connection timed out":            "The connection timed out. The server may be slow or unreachable.",
    "Too Many Requests":               "Too many requests. Please wait a moment and try again.",
    "already in an org":               "You already belong to an organisation. Leave it first before creating or joining another.",
    "org not found":                   "Organisation not found.",
    "not org owner":                   "Only the organisation owner can perform this action.",
    "member not found":                "That member was not found in your organisation.",
    "already a member":                "That user is already a member of your organisation.",
    "user not found":                  "No account found with that email address.",
    "cannot remove owner":             "The organisation owner cannot be removed. Transfer ownership first.",
}

def friendly_error(detail: str) -> str:
    if not detail:
        return "Something went wrong. Please try again."
    for key, msg in FRIENDLY_ERRORS.items():
        if key.lower() in str(detail).lower():
            return msg
    return str(detail)


# ============================================================
# DATABASE
# ============================================================

class BlockingPool(ThreadedConnectionPool):
    """Waits for a free connection instead of failing when all are busy."""

    def __init__(self, minconn, maxconn, **kwargs):
        super().__init__(minconn, maxconn, **kwargs)
        self._slots = threading.BoundedSemaphore(maxconn)
        self._last_used: dict[int, float] = {}        # when each connection was last handed back

    def getconn(self, key=None):
        if not self._slots.acquire(timeout=10):
            raise psycopg2.OperationalError("connection pool timeout")
        try:
            while True:
                conn = super().getconn(key)
                if self._alive(conn):
                    return conn
                super().putconn(conn, key, close=True)
        except Exception:
            self._slots.release()
            raise

    def _alive(self, conn) -> bool:
        """Databases that sleep when idle drop our connections. Check one before reusing it after a pause."""
        if time.monotonic() - self._last_used.get(id(conn), time.monotonic()) < 30:
            return True
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
            conn.rollback()
            return True
        except psycopg2.Error:
            return False

    def putconn(self, conn=None, key=None, close=False):
        try:
            self._last_used[id(conn)] = time.monotonic()
            super().putconn(conn, key, close)
            if conn.closed:
                self._last_used.pop(id(conn), None)
        finally:
            self._slots.release()


# During a request: whose request it is. Outside requests (start, scheduled checks, scripts) there is none.
_request_scope: ContextVar[Optional[dict]] = ContextVar("request_scope", default=None)
_holding = threading.local()
tenants_isolated = False            # does the database itself keep organizations apart? Set at start


@contextmanager
def db_cursor():
    """One transaction for tenant data. During a request the database shows only rows of the signed-in person and
    their organization, whatever the query says: see core/migrations.py. Commits on success, rolls back on error."""
    scope = _request_scope.get()
    with system_cursor() as cur:
        if scope is not None and tenants_isolated:
            cur.execute("SET LOCAL ROLE quantumguard_tenant; SELECT set_config('app.user_id', %s, TRUE), set_config('app.org_id', %s, TRUE)",
                        (scope.get("user") or "", scope.get("key_org") or ""))
        yield cur


@contextmanager
def system_cursor():
    """One transaction that sees every row. Only for signing in, joining an organization, administration and
    scheduled work, where the caller checks access itself."""
    # A request that holds one connection while it waits for another can block every other request doing the same
    if getattr(_holding, "one", False) and _request_scope.get() is not None:
        logger.error("nested database connection in one request")
        if ENVIRONMENT == "test":
            raise AssertionError("nested database connection in one request")
    conn = db_pool.getconn()
    outer, _holding.one = getattr(_holding, "one", False), True
    try:
        with conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            yield cur
    finally:
        _holding.one = outer
        db_pool.putconn(conn)


db_pool: Optional[BlockingPool] = None
USERS_MEMORY: dict[str, dict] = {}


def init_db():
    global db_pool, tenants_isolated
    if not DATABASE_URL:
        logger.warning("DATABASE_URL not set — using in-memory fallback")
        return
    try:
        url = DATABASE_URL.replace("postgres://", "postgresql://", 1)
        db_pool = BlockingPool(minconn=1, maxconn=10, dsn=url)
        conn = db_pool.getconn()
        try:
            cur = conn.cursor()

            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id              TEXT PRIMARY KEY,
                    email           TEXT UNIQUE NOT NULL,
                    name            TEXT,
                    hashed_password TEXT NOT NULL,
                    plan            TEXT DEFAULT 'free',
                    scan_count      INTEGER DEFAULT 0,
                    created_at      TIMESTAMP DEFAULT NOW()
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS scan_history (
                    id         TEXT PRIMARY KEY,
                    user_id    TEXT REFERENCES users(id) ON DELETE CASCADE,
                    user_email TEXT,
                    target     TEXT,
                    score      INTEGER,
                    findings   INTEGER,
                    scan_type  TEXT DEFAULT 'github',
                    org_id     TEXT,
                    created_at TIMESTAMP DEFAULT NOW()
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS organizations (
                    id         TEXT PRIMARY KEY,
                    name       TEXT NOT NULL,
                    slug       TEXT UNIQUE NOT NULL,
                    owner_id   TEXT REFERENCES users(id) ON DELETE CASCADE,
                    plan       TEXT DEFAULT 'free',
                    created_at TIMESTAMP DEFAULT NOW()
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS org_members (
                    id         TEXT PRIMARY KEY,
                    org_id     TEXT REFERENCES organizations(id) ON DELETE CASCADE,
                    user_id    TEXT REFERENCES users(id) ON DELETE CASCADE,
                    user_email TEXT NOT NULL,
                    role       TEXT DEFAULT 'member',
                    joined_at  TIMESTAMP DEFAULT NOW(),
                    UNIQUE(org_id, user_id)
                );
            """)

            cur.execute("""
                CREATE TABLE IF NOT EXISTS scan_ratings (
                    id         TEXT PRIMARY KEY,
                    user_id    TEXT,
                    scan_id    TEXT,
                    rating     INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
                    comment    TEXT,
                    created_at TIMESTAMP DEFAULT NOW()
                );
            """)

            # Safe migration — add org_id column if missing
            cur.execute("""
                DO $$
                BEGIN
                    IF NOT EXISTS (
                        SELECT 1 FROM information_schema.columns
                        WHERE table_name='scan_history' AND column_name='org_id'
                    ) THEN
                        ALTER TABLE scan_history ADD COLUMN org_id TEXT;
                    END IF;
                END $$;
            """)

            cur.execute("""
                ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE users ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT;
                CREATE INDEX IF NOT EXISTS idx_scan_history_org  ON scan_history (org_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_scan_history_user ON scan_history (user_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_org_members_user  ON org_members (user_id);

                CREATE TABLE IF NOT EXISTS org_invitations (
                    id         TEXT PRIMARY KEY,
                    org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
                    email      TEXT NOT NULL,
                    role       TEXT NOT NULL,
                    invited_by TEXT REFERENCES users(id) ON DELETE SET NULL,
                    status     TEXT NOT NULL DEFAULT 'pending',
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    expires_at TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '7 days'
                );
                CREATE UNIQUE INDEX IF NOT EXISTS uq_org_invitation_pending
                    ON org_invitations (org_id, email) WHERE status = 'pending';

                CREATE TABLE IF NOT EXISTS api_keys (
                    id           TEXT PRIMARY KEY,
                    org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
                    name         TEXT NOT NULL,
                    prefix       TEXT NOT NULL,
                    key_hash     TEXT NOT NULL UNIQUE,
                    created_by   TEXT REFERENCES users(id) ON DELETE SET NULL,
                    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    expires_at   TIMESTAMPTZ NOT NULL,
                    last_used_at TIMESTAMPTZ,
                    revoked_at   TIMESTAMPTZ
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    id         BIGSERIAL PRIMARY KEY,
                    at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    org_id     TEXT,
                    actor_id   TEXT,
                    actor_type TEXT NOT NULL,
                    action     TEXT NOT NULL,
                    target     TEXT,
                    outcome    TEXT NOT NULL,
                    ip         TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_log (org_id, id DESC);

                CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$ LANGUAGE plpgsql;
                DROP TRIGGER IF EXISTS audit_log_no_change ON audit_log;
                CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
                    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
            """)

            applied, tenants_isolated = migrate(conn)
            settings.claim_database(cur, ENVIRONMENT)
            conn.commit()
            cur.close()
            if not tenants_isolated:
                logger.error("TENANT ISOLATION IS ONLY IN THE APPLICATION: this database account may not create the role quantumguard_tenant")
            if applied:
                logger.info("Schema changes applied: %s", ", ".join(applied))
            logger.info("PostgreSQL connected — v4.0.0 tables ready")
        finally:
            db_pool.putconn(conn)
    except Exception as e:
        # Fail closed: silently switching to memory would hide every account and lose new ones.
        db_pool = None
        logger.error("Database init failed: %s", type(e).__name__)
        if isinstance(e, settings.UnsafeSettings):
            raise
        raise RuntimeError("DATABASE_URL is set but the database is not usable") from None


# ── User helpers ─────────────────────────────────────────────

def db_get_user(email: str) -> Optional[dict]:
    if db_pool is None:
        return USERS_MEMORY.get(email)
    conn = db_pool.getconn()
    try:
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT * FROM users WHERE email = %s", (email,))
        row = cur.fetchone()
        cur.close()
        return dict(row) if row else None
    finally:
        db_pool.putconn(conn)


def db_get_user_by_id(user_id: str) -> Optional[dict]:
    if db_pool is None:
        for u in USERS_MEMORY.values():
            if u.get("id") == user_id:
                return u
        return None
    conn = db_pool.getconn()
    try:
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
        row = cur.fetchone()
        cur.close()
        return dict(row) if row else None
    finally:
        db_pool.putconn(conn)


def db_create_user(user: dict) -> dict:
    if db_pool is None:
        USERS_MEMORY[user["email"]] = user
        return user
    conn = db_pool.getconn()
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO users (id, email, name, hashed_password, plan, scan_count, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
        """, (user["id"], user["email"], user["name"], user["hashed_password"],
              user["plan"], user["scan_count"], user["created_at"]))
        conn.commit()
        cur.close()
        return user
    finally:
        db_pool.putconn(conn)


def db_increment_scan_count(email: str):
    if db_pool is None:
        if email in USERS_MEMORY:
            USERS_MEMORY[email]["scan_count"] += 1
        return
    conn = db_pool.getconn()
    try:
        cur = conn.cursor()
        cur.execute("UPDATE users SET scan_count = scan_count + 1 WHERE email = %s", (email,))
        conn.commit()
        cur.close()
    finally:
        db_pool.putconn(conn)


def db_save_scan(user_id: str, user_email: str, target: str,
                 score: int, findings: int, scan_type: str = "github",
                 org_id: Optional[str] = None, report: Optional[dict] = None) -> Optional[str]:
    if db_pool is None:
        return None
    from services.store import dumps, target_key
    scan_id = str(uuid.uuid4())
    with db_cursor() as cur:
        cur.execute("""
            INSERT INTO scan_history (id, user_id, user_email, target, score, findings, scan_type, org_id, target_key, report)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """, (scan_id, user_id, user_email, target, score, findings, scan_type, org_id,
              target_key(scan_type, target), dumps(report)))
    return scan_id


def db_get_scan_history(user_id: str, limit: int = 50) -> list:
    if db_pool is None:
        return []
    with db_cursor() as cur:
        cur.execute("""
            SELECT id, target, score, findings, scan_type, org_id, created_at FROM scan_history WHERE user_id = %s AND org_id IS NULL
            ORDER BY created_at DESC LIMIT %s
        """, (user_id, limit))
        return [dict(r) for r in cur.fetchall()]


# ── Org helpers ──────────────────────────────────────────────

def db_get_membership(user_id: str) -> Optional[dict]:
    """The user's organisation plus their role in it, or None."""
    if db_pool is None:
        return None
    with system_cursor() as cur:
        cur.execute("""
            SELECT o.*, CASE WHEN o.owner_id = %(u)s THEN 'owner'
                             WHEN m.role = 'owner'   THEN 'member'
                             ELSE m.role END AS role
            FROM organizations o
            LEFT JOIN org_members m ON m.org_id = o.id AND m.user_id = %(u)s
            WHERE o.owner_id = %(u)s OR m.user_id = %(u)s
            ORDER BY (o.owner_id = %(u)s) DESC, m.joined_at LIMIT 1
        """, {"u": user_id})
        row = cur.fetchone()
        return dict(row) if row else None


def db_get_org_members(org_id: str) -> list:
    if db_pool is None:
        return []
    with db_cursor() as cur:
        cur.execute("""
            SELECT m.*, u.name, u.plan, u.scan_count
            FROM org_members m
            JOIN users u ON u.id = m.user_id
            WHERE m.org_id = %s
            ORDER BY m.joined_at ASC
        """, (org_id,))
        return [dict(r) for r in cur.fetchall()]


def db_get_org_scans(org_id: str, limit: int = 100) -> list:
    if db_pool is None:
        return []
    with db_cursor() as cur:
        cur.execute("""
            SELECT s.id, s.target, s.score, s.findings, s.scan_type, s.user_email, s.created_at, u.name as user_name
            FROM scan_history s
            LEFT JOIN users u ON u.id = s.user_id
            WHERE s.org_id = %s
            ORDER BY s.created_at DESC LIMIT %s
        """, (org_id, limit))
        return [dict(r) for r in cur.fetchall()]


def _make_slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower().strip()).strip("-")
    return f"{slug}-{uuid.uuid4().hex[:6]}"


# ── Audit log ────────────────────────────────────────────────

def audit(request: Request, action: str, actor: Optional[dict] = None, org_id: Optional[str] = None,
          target: Optional[str] = None, outcome: str = "success") -> None:
    """Append a security event. Never pass secrets or e-mail addresses in `target`."""
    actor_id = actor.get("id") if actor else None
    actor_type = actor.get("kind", "user") if actor else "anonymous"
    ip = client_ip(request)
    logger.info("audit action=%s outcome=%s actor=%s:%s org=%s target=%s",
                action, outcome, actor_type, actor_id, org_id, target)
    if db_pool is None:
        return
    try:
        with system_cursor() as cur:
            cur.execute("""INSERT INTO audit_log (org_id, actor_id, actor_type, action, target, outcome, ip)
                           VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                        (org_id, actor_id, actor_type, action, (target or "")[:300] or None, outcome, ip))
    except Exception as exc:
        logger.error("AUDIT WRITE FAILED action=%s: %s", action, type(exc).__name__)


# ============================================================
# PASSWORD HASHING
# ============================================================

pwd_context = CryptContext(schemes=["sha256_crypt"], deprecated="auto")

def hash_password(plain: str) -> str:
    return pwd_context.hash(plain)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

# Verified against when the account does not exist, so response time gives nothing away.
_DUMMY_HASH = pwd_context.hash(uuid.uuid4().hex)


# ============================================================
# JWT
# ============================================================

def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status_code=401, detail=friendly_error(detail),
                         headers={"WWW-Authenticate": "Bearer"})


def _presented_token(request: Request, credentials: Optional[HTTPAuthorizationCredentials]) -> Optional[str]:
    """A program's bearer token, or our own site's cookie. The cookie counts only with a header that other
    sites cannot send without our permission (CORS), so they cannot act for a signed-in visitor."""
    if credentials:
        return credentials.credentials
    cookie, origin = request.cookies.get(sessions.COOKIE), request.headers.get("origin")
    if not cookie or request.headers.get("x-qg-client") != "web" or (origin and origin not in CORS_ORIGINS):
        return None
    return cookie


def _user_from_token(token: str) -> dict:
    """Resolve a session token to a live session of a live account."""
    try:
        claims = tokens.read(token, sessions.AUDIENCE, ("sid", "tv"))
    except jwt.PyJWTError:
        raise _unauthorized("Invalid or expired token")
    user = db_get_user_by_id(claims["sub"])
    if not user or claims["tv"] != (user.get("token_version") or 0):
        raise _unauthorized("Invalid or expired token")
    session = sessions.check(claims["sid"], user["id"])
    if not session:
        raise _unauthorized("Invalid or expired token")
    return {**user, "kind": "user", "session": session}


def _org_from_api_key(key: str) -> dict:
    if db_pool is None or not org_keys.looks_valid(key):
        raise HTTPException(status_code=401, detail="Invalid API key")
    with system_cursor() as cur:
        cur.execute("""
            UPDATE api_keys k SET last_used_at = NOW() FROM organizations o
            WHERE k.key_hash = %s AND k.revoked_at IS NULL AND k.expires_at > NOW() AND o.id = k.org_id
            RETURNING k.id, k.org_id, k.name, o.plan
        """, (org_keys.digest(key),))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return {"id": row["id"], "org_id": row["org_id"], "plan": row["plan"],
            "email": f"api-key:{row['name']}", "kind": "api_key"}


# ============================================================
# AUTH DEPENDENCIES
# ============================================================

security = HTTPBearer(auto_error=False)


def _act_for(**who) -> None:
    scope = _request_scope.get()
    if scope is not None:
        scope.update(who)


def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
) -> dict:
    """The signed-in person."""
    token = _presented_token(request, credentials)
    if not token:
        raise _unauthorized("Authentication required")
    user = _user_from_token(token)
    request.state.identity = user
    _act_for(user=user["id"])
    return user


def get_optional_identity(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    x_api_key: Optional[str] = Header(None),
) -> Optional[dict]:
    """Who is scanning: API key, signed-in person, or None for anonymous."""
    identity = None
    if x_api_key:
        identity = _org_from_api_key(x_api_key)
        _act_for(key_org=identity["org_id"])
    elif _presented_token(request, credentials):
        try:
            identity = get_current_user(request, credentials)
            org = db_get_membership(identity["id"])
            if org and org["plan"] == "pro":
                identity = {**identity, "plan": "pro"}
        except HTTPException:
            identity = None  # an expired session still gets the anonymous quota
    request.state.identity = identity
    return identity


def require(permission: Perm):
    """Dependency: caller's organisation and role, after checking the permission."""
    def dependency(request: Request, user: dict = Depends(get_current_user)) -> dict:
        if db_pool is None:
            raise HTTPException(status_code=503, detail="Database required for org features.")
        org = db_get_membership(user["id"])
        if not org:
            raise HTTPException(status_code=404, detail="You don't belong to any organisation.")
        if not can(org["role"], permission):
            audit(request, "access.denied", user, org["id"], permission.value, "denied")
            raise HTTPException(status_code=403, detail="Your role does not allow this action.")
        return {"org": org, "role": org["role"], "user": user}
    return dependency


# ============================================================
# RATE LIMITER
# ============================================================

def _rate_key(request: Request) -> str:
    identity = getattr(request.state, "identity", None)
    return f"{identity['kind']}:{identity['id']}" if identity else f"ip:{client_ip(request)}"


def _quota_key(request: Request) -> str:
    identity = getattr(request.state, "identity", None)
    if not identity:
        return f"anonymous|ip:{client_ip(request)}"
    owner = identity["org_id"] if identity["kind"] == "api_key" else identity["id"]
    return f"{identity.get('plan') or 'free'}|{identity['kind']}:{owner}"


# Counters live in PostgreSQL, so several servers share them and a restart does not reset them. Redis also works.
limiter = Limiter(key_func=_rate_key, storage_uri=os.getenv("RATE_LIMIT_STORAGE_URI") or ("quantumguard-db://" if DATABASE_URL else "memory://"))
scan_quota = limiter.shared_limit(daily_quota, scope="scans", key_func=_quota_key)


# ============================================================
# APP
# ============================================================

app = FastAPI(
    title="QuantumGuard API",
    description="Post-quantum cryptography vulnerability scanner",
    version="4.0.0",
    docs_url="/docs" if ENVIRONMENT == "development" else None,
    redoc_url=None,
)

app.state.limiter = limiter


def _ask_again(request: Request, exc) -> JSONResponse:
    return JSONResponse({"detail": exc.detail, "reauth": True}, status_code=403)


app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.on_event("startup")
async def startup():
    init_db()
    logger.info("QuantumGuard API v4.0.0 started")


@app.on_event("shutdown")
async def shutdown():
    if db_pool:
        db_pool.closeall()


# ============================================================
# HTTP HARDENING
# ============================================================

def _cookie(token: str) -> str:
    """HttpOnly: page scripts cannot read it. SameSite=Strict: other sites cannot make the browser send it."""
    lives = int(sessions.WHOLE.total_seconds()) if token else 0
    return f"{sessions.COOKIE}={token}; Max-Age={lives}; Path=/; HttpOnly; SameSite=Strict" + ("" if sessions.LOCAL else "; Secure")


class HardeningMiddleware:
    """Caps request bodies (including chunked ones) and adds security headers."""

    HEADERS = [
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"referrer-policy", b"no-referrer"),
        (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
    ]

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        limit = MAX_ZIP_SIZE + 64 * 1024 if scope["path"].endswith("-zip") else 2 * 1024 * 1024 if scope["path"] == "/collector/results" else MAX_JSON_BODY
        length = dict(scope["headers"]).get(b"content-length", b"0")
        if not length.isdigit() or int(length) > limit:
            return await JSONResponse({"detail": friendly_error("ZIP too large") if limit > MAX_ZIP_SIZE
                                       else "Request is too large."}, status_code=413)(scope, receive, send)
        scope["state"] = state = scope.get("state") or {}
        _request_scope.set({})             # each request runs in its own context; filled in once we know who asks
        seen = 0

        async def limited_receive():
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                raise HTTPException(status_code=413, detail="Request is too large.")
            return message

        async def hardened_send(message):
            if message["type"] == "http.response.start":
                present = {k.lower() for k, _ in message["headers"]}
                message["headers"] = [*message["headers"], *(h for h in self.HEADERS if h[0] not in present)]
                if b"cache-control" not in present:
                    message["headers"].append((b"cache-control", b"no-store"))
                if "session_cookie" in state:
                    message["headers"].append((b"set-cookie", _cookie(state["session_cookie"]).encode()))
            await send(message)

        await self.app(scope, limited_receive, hardened_send)


app.add_middleware(HardeningMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,           # the session cookie; only for the origins listed above
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-QG-Client"],
    max_age=3600,
)


# ============================================================
# MODELS
# ============================================================

_EMAIL = r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s.]{2,63}$"


class RegisterRequest(BaseModel):
    email:    str = Field(max_length=254, pattern=_EMAIL)
    password: str = Field(max_length=128)
    name:     Optional[str] = Field("", max_length=100)

class LoginRequest(BaseModel):
    email:    str = Field(max_length=254)
    password: str = Field(max_length=128)

class PasswordChangeRequest(BaseModel):
    current_password: str = Field("", max_length=128)      # not needed if none is set, as after Google sign-in
    new_password:     str = Field(max_length=128)

class ScanRequest(BaseModel):
    directory: str = Field(max_length=1000)

class GitScanRequest(BaseModel):
    github_url:   str = Field(max_length=300)
    github_token: Optional[str] = Field(None, max_length=300, pattern=r"^[A-Za-z0-9_]*$")

class TLSRequest(BaseModel):
    domain: str = Field(max_length=300)

class UnifiedRiskRequest(GitScanRequest):
    domain: Optional[str] = Field(None, max_length=300)

class OrgCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)

class OrgInviteRequest(BaseModel):
    email: str = Field(max_length=254, pattern=_EMAIL)
    role:  str = "member"

class RoleRequest(BaseModel):
    role: str

class ApiKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=60, pattern=r"^[\w .-]+$")
    expires_in_days: int = Field(90, ge=1, le=365)

class AIFixRequest(BaseModel):
    finding: dict


# ============================================================
# HELPERS
# ============================================================

class BillingBody(BaseModel):
    """Identity always comes from the token. Older clients also send user_id and
    user_email; both are ignored."""
    model_config = ConfigDict(extra="ignore")
    session_id: Optional[str] = Field(None, max_length=200, pattern=r"^cs_[A-Za-z0-9_]+$")


class RateRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    scan_id: Optional[str] = Field(None, max_length=64)
    rating:  int
    comment: Optional[str] = Field(None, max_length=2000)


def _server_error(where: str, exc: Exception) -> HTTPException:
    """Log the cause under a reference and give the caller only the reference."""
    ref = uuid.uuid4().hex[:8]
    logger.error("%s failed ref=%s: %s: %s", where, ref, type(exc).__name__, str(exc)[:300])
    return HTTPException(status_code=500, detail=f"Something went wrong on our end. Reference: {ref}")


@contextmanager
def api_errors(where: str):
    try:
        yield
    except HTTPException as exc:
        raise HTTPException(status_code=exc.status_code, detail=friendly_error(exc.detail))
    except (BlockedTarget, UnsafeArchive, TLSCheckError) as exc:
        raise HTTPException(status_code=400, detail=friendly_error(str(exc)))
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail=friendly_error("Invalid ZIP"))
    except requests.RequestException as exc:
        logger.warning("%s: GitHub unreachable: %s", where, type(exc).__name__)
        # Not 502: the UI reads that as "our API is starting up" and retries.
        raise HTTPException(status_code=424, detail="We could not reach GitHub. Please try again in a moment.")
    except Exception as exc:
        raise _server_error(where, exc)


# Scans read much and compute much. Beyond this many at once, people are asked to come back instead of
# everyone's scan becoming slow or the server running out of memory.
SCAN_SLOTS = threading.BoundedSemaphore(int(os.getenv("MAX_SCANS_AT_ONCE", "2")))
DOWNLOAD_SLOTS = threading.BoundedSemaphore(int(os.getenv("MAX_DOWNLOADS_AT_ONCE", "3")))
SLOT_WAIT_SECONDS = 5


@contextmanager
def slot(slots: threading.BoundedSemaphore):
    if not slots.acquire(timeout=SLOT_WAIT_SECONDS):
        raise HTTPException(status_code=503, detail="Many scans are running right now. Please try again in a minute.")
    try:
        yield
    finally:
        slots.release()


@contextmanager
def extracted(content: bytes, single_root: bool = False):
    """Extract an archive to a private temp directory that is always removed. Holds a scan slot meanwhile."""
    with slot(SCAN_SLOTS), _extracted(content, single_root) as folder:
        yield folder


@contextmanager
def _extracted(content: bytes, single_root: bool):
    temp_dir = tempfile.mkdtemp(prefix="qg-")
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            safe_extract(archive, temp_dir)
        entries = os.listdir(temp_dir)
        only = os.path.join(temp_dir, entries[0]) if len(entries) == 1 else temp_dir
        yield only if single_root and os.path.isdir(only) else temp_dir
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _read_upload(file: UploadFile) -> bytes:
    if not (file.filename or "").lower().endswith(".zip"):
        raise HTTPException(status_code=400, detail="Only ZIP files allowed")
    content = file.file.read(MAX_ZIP_SIZE + 1)
    if len(content) > MAX_ZIP_SIZE:
        raise HTTPException(status_code=400, detail="ZIP too large")
    return content


def _download_github_zip(github_url: str, github_token: Optional[str] = None):
    owner, repo = parse_github_url(github_url)
    headers = {"User-Agent": "QuantumGuard/4.0.0"}
    if github_token:
        # Private repositories need the API; the token has its own rate limit.
        headers.update(Accept="application/vnd.github+json", Authorization=f"token {github_token}")
        url = f"https://api.github.com/repos/{owner}/{repo}/zipball"
    else:
        # The anonymous API allows 60 calls an hour per address, and cloud hosts share
        # addresses with other customers. The plain download host has no such limit.
        url = f"https://codeload.github.com/{owner}/{repo}/zip/HEAD"

    # requests drops the Authorization header when GitHub redirects to its download host.
    with slot(DOWNLOAD_SLOTS), requests.get(url, headers=headers, timeout=30, stream=True) as resp:
        if resp.status_code != 200:
            logger.warning("GitHub download refused: HTTP %s", resp.status_code)
            if resp.status_code == 429 or resp.headers.get("X-RateLimit-Remaining") == "0":
                raise HTTPException(status_code=429, detail="GitHub is limiting downloads right now. Please try again later.")
            raise HTTPException(status_code=400, detail="Could not download repo")
        content = bytearray()
        for chunk in resp.iter_content(64 * 1024):
            content += chunk
            if len(content) > MAX_REPO_ZIP:
                raise HTTPException(status_code=400, detail="Repo ZIP too large")
    return bytes(content), owner, repo


def _record_scan(request: Request, identity: Optional[dict], target: str,
                 score: int, findings: int, scan_type: str, report: Optional[dict] = None) -> Optional[str]:
    """Save to history and return the scan id. Demo and anonymous scans are not saved."""
    if not identity or identity.get("is_demo"):
        return None
    if identity["kind"] == "api_key":
        org_id, user_id = identity["org_id"], None
    else:
        org = db_get_membership(identity["id"])
        org_id = org["id"] if org and can(org["role"], Perm.SCAN_RUN) else None
        user_id = identity["id"]
        db_increment_scan_count(identity["email"])
    scan_id = db_save_scan(user_id, identity["email"], target, score, findings, scan_type, org_id=org_id, report=report)
    audit(request, f"scan.{scan_type}", identity, org_id, target)
    return scan_id


TIMEOUT_WARNING = "Scan stopped at the time limit. Results are partial, so the score may be too high."


def _summarize_findings(findings):
    sev  = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    conf = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev[f.get("severity", "MEDIUM")]    = sev.get(f.get("severity", "MEDIUM"), 0) + 1
        conf[f.get("confidence", "MEDIUM")] = conf.get(f.get("confidence", "MEDIUM"), 0) + 1
    return sev, conf


def _build_priority_actions(findings, sev, score):
    actions = []
    if sev.get("CRITICAL", 0) > 0:
        actions.append({"priority": "P1", "title": "Fix critical vulnerabilities immediately",
                        "description": f"{sev['CRITICAL']} critical findings.", "timeline": "Within 30 days"})
    if sev.get("HIGH", 0) > 0:
        actions.append({"priority": "P2", "title": "Remediate high-severity risks",
                        "description": f"{sev['HIGH']} high findings.", "timeline": "Within 90 days"})
    if sev.get("MEDIUM", 0) > 0:
        actions.append({"priority": "P3", "title": "Plan medium-severity migration",
                        "description": f"{sev['MEDIUM']} medium findings.", "timeline": "Within 6 months"})
    if score < 50:
        actions.append({"priority": "P1", "title": "Begin NIST PQC migration planning",
                        "description": "Score below 50.", "timeline": "Within 60 days"})
    if not actions:
        actions.append({"priority": "P4", "title": "Maintain monitoring",
                        "description": "No major issues.", "timeline": "Ongoing"})
    return actions


def _build_top_findings(findings):
    return [
        {"file": f.get("file", "").split("/")[-1], "line": f.get("line"),
         "vulnerability": f.get("vulnerability"), "severity": f.get("severity"),
         "confidence": f.get("confidence"),
         "recommended_fix": f.get("recommended_fix") or f.get("replacement")}
        for f in findings[:10] if f.get("confidence") != "LOW"
    ]


# ============================================================
# AUTH ENDPOINTS
# ============================================================

def _session(request: Request, user: dict, how: str = "password") -> dict:
    """Start a session. Our own site gets it as a cookie its scripts cannot read; programs get a token."""
    sid = sessions.start(user["id"], request, how)
    if how != "demo" and sessions.new_place(user["id"], sid):
        accounts._tell(user, "New sign-in to your account", f"Your account was opened from a place and a device we have not seen before. If it was you, there is nothing to do. {accounts.NOT_YOU}", request)
    token = tokens.sign({"sub": user["id"], "sid": sid, "tv": user.get("token_version") or 0}, sessions.AUDIENCE, sessions.WHOLE)
    body = {"expires_in": int(sessions.WHOLE.total_seconds()), "idle_timeout": int(sessions.IDLE.total_seconds()),
            "user": {k: user.get(k) for k in ("id", "email", "name", "plan", "scan_count")}}
    if request.headers.get("x-qg-client") == "web":
        request.state.session_cookie = token
        return body
    return {"access_token": token, "token_type": "bearer", **body}


def _bump_token_version(user: dict, new_hash: Optional[str] = None) -> dict:
    """End every session of this user."""
    sessions.end(user["id"])
    if db_pool is None:
        stored = USERS_MEMORY[user["email"]]
        stored["token_version"] = (stored.get("token_version") or 0) + 1
        if new_hash:
            stored["hashed_password"] = new_hash
        return stored
    with system_cursor() as cur:
        if new_hash:
            accounts.set_password(cur, user["id"], new_hash)
            cur.execute("UPDATE users SET password_set = TRUE WHERE id = %s", (user["id"],))
        cur.execute("UPDATE users SET token_version = token_version + 1 WHERE id = %s RETURNING *", (user["id"],))
        return dict(cur.fetchone())


@app.post("/auth/register", tags=["Auth"])
@limiter.limit("10/hour")
def register(request: Request, body: RegisterRequest, tasks: BackgroundTasks):
    email = body.email.lower().strip()
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail=friendly_error("Password must be at least"))
    if db_get_user(email):
        raise HTTPException(status_code=409, detail=friendly_error("Email already registered"))
    sso.refuse_other_ways(request, {"email": email})
    user = {
        "id":              str(uuid.uuid4()),
        "email":           email,
        "name":            body.name or email.split("@")[0],
        "hashed_password": hash_password(body.password),
        "created_at":      datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "scan_count":      0,
        "plan":            "free",
    }
    try:
        db_create_user(user)
    except psycopg2.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail=friendly_error("Email already registered"))
    audit(request, "auth.register", user)
    tasks.add_task(accounts.send_verification, user, brand.site_for(request))
    return _session(request, user)


@app.post("/auth/login", tags=["Auth"])
@limiter.limit("20/hour")
def login(request: Request, body: LoginRequest):
    email = body.email.lower().strip()
    sessions.refuse_guessing(email, request)
    user = db_get_user(email)
    valid = verify_password(body.password, accounts.password_hash(user) if user else _DUMMY_HASH)
    if not user or not valid:
        sessions.count_failure(email, request)
        audit(request, "auth.login", user, outcome="denied")
        raise HTTPException(status_code=401, detail=friendly_error("Invalid email or password"))
    sessions.forget_failures(email, request)
    return accounts.finish_login(request, user)


@app.get("/auth/me", tags=["Auth"])
def get_me(current_user: dict = Depends(get_current_user)):
    user_data = {k: current_user[k] for k in
                 ("id", "email", "name", "plan", "scan_count", "created_at")
                 if k in current_user}
    user_data.update(email_verified=bool(current_user.get("email_verified_at")), two_step=bool(current_user.get("totp_enabled_at")),
                     password_set=current_user.get("password_set", True), is_demo=bool(current_user.get("is_demo")),
                     email_alerts=current_user.get("email_alerts", True), email_ready=mailer.configured(), google_linked=accounts.google_linked(current_user["id"]), signed_in_with=current_user["session"]["how"],
                     platform_admin=current_user["email"] in os.getenv("PLATFORM_ADMIN_EMAILS", "").lower().replace(" ", "").split(","))
    org = db_get_membership(current_user["id"])
    if org:
        user_data["org"] = {"id": org["id"], "name": org["name"], "slug": org["slug"], "role": org["role"]}
    return user_data


@app.post("/auth/logout", tags=["Auth"])
def logout(request: Request, current_user: dict = Depends(get_current_user)):
    """End this session on the server, not only in the browser."""
    sessions.end(current_user["id"], only=current_user["session"]["id"])
    request.state.session_cookie = ""
    audit(request, "auth.logout", current_user)
    return {"message": "Signed out."}


@app.post("/auth/logout-all", tags=["Auth"])
@limiter.limit("10/hour")
def logout_all(request: Request, current_user: dict = Depends(get_current_user)):
    """Sign out everywhere, including any stolen token."""
    accounts.not_demo(current_user)
    _bump_token_version(current_user)
    request.state.session_cookie = ""
    audit(request, "auth.logout_all", current_user)
    return {"message": "Signed out on all devices."}


@app.post("/auth/change-password", tags=["Auth"])
@limiter.limit("5/hour")
def change_password(request: Request, body: PasswordChangeRequest,
                    current_user: dict = Depends(get_current_user)):
    accounts.not_demo(current_user)
    accounts.prove(request, {"password_set": True, **current_user}, body.current_password)
    if len(body.new_password) < 8:
        raise HTTPException(status_code=400, detail=friendly_error("Password must be at least"))
    user = _bump_token_version(current_user, hash_password(body.new_password))
    audit(request, "auth.change_password", current_user)
    accounts._tell(current_user, "Your password was changed", f"Your other devices were signed out. {accounts.NOT_YOU}", request)
    return _session(request, user, current_user["session"]["how"])


@app.get("/auth/history", tags=["Auth"])
def get_history(current_user: dict = Depends(get_current_user)):
    history = db_get_scan_history(current_user["id"])
    return {"history": history, "total": len(history)}


# ============================================================
# ORG ENDPOINTS
# ============================================================
# Every handler takes its organisation from require(...), never from the request,
# so a caller cannot name another tenant's organisation.

def _lock_user_without_org(cur, user_id: str) -> None:
    """Serialise joins so one user cannot end up in two organisations."""
    cur.execute("SELECT id FROM users WHERE id = %s FOR UPDATE", (user_id,))
    cur.execute("""SELECT 1 FROM org_members WHERE user_id = %s
                   UNION ALL SELECT 1 FROM organizations WHERE owner_id = %s""", (user_id, user_id))
    if cur.fetchone():
        raise HTTPException(status_code=409, detail=friendly_error("already in an org"))


def _need_db() -> None:
    if db_pool is None:
        raise HTTPException(status_code=503, detail="Database required for org features.")


@app.post("/org/create", tags=["Org"])
@limiter.limit("5/hour")
def org_create(request: Request, body: OrgCreateRequest, current_user: dict = Depends(get_current_user)):
    _need_db(), accounts.not_demo(current_user), accounts.need_verified(current_user)
    name = body.name.strip()
    org_id, slug = str(uuid.uuid4()), _make_slug(name)
    with system_cursor() as cur:
        _lock_user_without_org(cur, current_user["id"])
        cur.execute("INSERT INTO organizations (id, name, slug, owner_id, plan) VALUES (%s, %s, %s, %s, 'free')",
                    (org_id, name, slug, current_user["id"]))
        cur.execute("INSERT INTO org_members (id, org_id, user_id, user_email, role) VALUES (%s, %s, %s, %s, 'owner')",
                    (str(uuid.uuid4()), org_id, current_user["id"], current_user["email"]))
    audit(request, "org.create", current_user, org_id)
    return {
        "org": {"id": org_id, "name": name, "slug": slug, "owner_id": current_user["id"], "plan": "free"},
        "message": f"Organisation '{name}' created successfully.",
    }


@app.post("/org/invite", tags=["Org"])
@limiter.limit("20/hour")
def org_invite(request: Request, body: OrgInviteRequest, tasks: BackgroundTasks, ctx: dict = Depends(require(Perm.MEMBER_INVITE))):
    """Create an invitation. Nobody joins, or shares scans, until they accept it."""
    accounts.not_demo(ctx["user"]), accounts.need_verified(ctx["user"])
    if body.role not in ASSIGNABLE_ROLES:
        raise HTTPException(status_code=400, detail=f"Role must be one of: {', '.join(sorted(ASSIGNABLE_ROLES))}.")
    if body.role == "admin" and not can(ctx["role"], Perm.ADMIN_MANAGE):
        raise HTTPException(status_code=403, detail="Only the organisation owner can invite admins.")
    if body.role == "admin":
        sessions.need_fresh(ctx["user"])
    email, org = body.email.lower().strip(), ctx["org"]
    invite_id = str(uuid.uuid4())
    with db_cursor() as cur:
        cur.execute("SELECT 1 FROM org_members WHERE org_id = %s AND user_email = %s", (org["id"], email))
        if cur.fetchone():
            raise HTTPException(status_code=409, detail=friendly_error("already a member"))
        cur.execute("""
            INSERT INTO org_invitations (id, org_id, email, role, invited_by) VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (org_id, email) WHERE status = 'pending' DO UPDATE
               SET role = EXCLUDED.role, invited_by = EXCLUDED.invited_by,
                   created_at = NOW(), expires_at = NOW() + INTERVAL '7 days'
            RETURNING id
        """, (invite_id, org["id"], email, body.role, ctx["user"]["id"]))
        invite_id = cur.fetchone()["id"]
    audit(request, "org.invite", ctx["user"], org["id"], f"invitation:{invite_id} role:{body.role}")
    tasks.add_task(mailer.send, email, f"Join {org['name']} on QuantumGuard",
                   [f"{ctx['user'].get('name') or ctx['user']['email']} invited you to join {org['name']} as {body.role}.",
                    "Sign in or create an account with this address, then accept the invitation. It expires in 7 days."],
                   ("Open QuantumGuard", f"{mailer.SITE}/app/team"))
    # Same answer whether or not the address has an account.
    how = "We sent them an e-mail." if mailer.configured() else "Ask them to sign in with this address and open the Team page."
    return {"message": f"{email} is invited. {how}",
            "invitation_id": invite_id}


@app.get("/org/invitations", tags=["Org"])
def my_invitations(current_user: dict = Depends(get_current_user)):
    """Invitations waiting for the signed-in user."""
    if db_pool is None or not current_user.get("email_verified_at"):
        return {"invitations": []}          # who invited this address is not shown to someone who has not proven it
    with system_cursor() as cur:
        cur.execute("""
            SELECT i.id, i.role, i.expires_at, o.name AS org_name, u.email AS invited_by
            FROM org_invitations i JOIN organizations o ON o.id = i.org_id
            LEFT JOIN users u ON u.id = i.invited_by
            WHERE i.email = %s AND i.status = 'pending' AND i.expires_at > NOW() ORDER BY i.created_at DESC
        """, (current_user["email"],))
        return {"invitations": [dict(r) for r in cur.fetchall()]}


@app.post("/org/invitations/{invitation_id}/{decision}", tags=["Org"])
@limiter.limit("20/hour")
def answer_invitation(request: Request, invitation_id: str, decision: str,
                      current_user: dict = Depends(get_current_user)):
    _need_db(), accounts.need_verified(current_user)
    if decision not in ("accept", "decline"):
        raise HTTPException(status_code=404, detail="Not Found")
    with system_cursor() as cur:
        cur.execute("""SELECT * FROM org_invitations WHERE id = %s AND email = %s
                       AND status = 'pending' AND expires_at > NOW() FOR UPDATE""",
                    (invitation_id, current_user["email"]))
        invite = cur.fetchone()
        if not invite:
            raise HTTPException(status_code=404, detail="Invitation not found or expired.")
        if decision == "accept":
            _lock_user_without_org(cur, current_user["id"])
            cur.execute("INSERT INTO org_members (id, org_id, user_id, user_email, role) VALUES (%s, %s, %s, %s, %s)",
                        (str(uuid.uuid4()), invite["org_id"], current_user["id"], current_user["email"], invite["role"]))
        cur.execute("UPDATE org_invitations SET status = %s WHERE id = %s",
                    ("accepted" if decision == "accept" else "declined", invitation_id))
    audit(request, f"org.invitation_{decision}", current_user, invite["org_id"], f"invitation:{invitation_id}")
    return {"message": "You have joined the organisation." if decision == "accept" else "Invitation declined."}


@app.get("/org/me", tags=["Org"])
def org_me(ctx: dict = Depends(require(Perm.ORG_READ))):
    org = ctx["org"]
    members = db_get_org_members(org["id"])
    owner = db_get_user_by_id(org["owner_id"]) or {}
    return {
        "org": {
            "id": org["id"], "name": org["name"], "slug": org["slug"],
            "plan": org["plan"], "created_at": str(org["created_at"]),
            "owner": {"id": org["owner_id"], "email": owner.get("email", ""), "name": owner.get("name", "")},
        },
        "role":         ctx["role"],
        "permissions":  sorted(p.value for p in Perm if can(ctx["role"], p)),
        "members":      members,
        "member_count": len(members),
    }


_KEYS_NOTE = " API keys they created were revoked: {}. Create new ones where they were used."


def _revoke_keys(cur, org_id: str, user_id: str) -> int:
    """Whoever created a key has seen it, so it stops working when they may no longer manage keys."""
    cur.execute("UPDATE api_keys SET revoked_at = NOW() WHERE org_id = %s AND created_by = %s AND revoked_at IS NULL", (org_id, user_id))
    return cur.rowcount


def _find_member(cur, org_id: str, email: str) -> dict:
    cur.execute("SELECT * FROM org_members WHERE org_id = %s AND user_email = %s FOR UPDATE",
                (org_id, email.lower().strip()))
    member = cur.fetchone()
    if not member:
        raise HTTPException(status_code=404, detail=friendly_error("member not found"))
    return member


@app.patch("/org/member/{email}", tags=["Org"])
@limiter.limit("30/hour")
def org_change_role(request: Request, email: str, body: RoleRequest,
                    ctx: dict = Depends(require(Perm.ADMIN_MANAGE))):
    if body.role not in ASSIGNABLE_ROLES:
        raise HTTPException(status_code=400, detail=f"Role must be one of: {', '.join(sorted(ASSIGNABLE_ROLES))}.")
    if body.role == "admin":
        sessions.need_fresh(ctx["user"])
    org = ctx["org"]
    with db_cursor() as cur:
        member = _find_member(cur, org["id"], email)
        if member["user_id"] == org["owner_id"]:
            raise HTTPException(status_code=400, detail="The owner's role cannot be changed.")
        cur.execute("UPDATE org_members SET role = %s WHERE id = %s", (body.role, member["id"]))
        keys = 0 if can(body.role, Perm.APIKEY_MANAGE) else _revoke_keys(cur, org["id"], member["user_id"])
    audit(request, "org.role_change", ctx["user"], org["id"],
          f"user:{member['user_id']} {member['role']}->{body.role}")
    return {"message": f"{member['user_email']} is now {body.role}.{_KEYS_NOTE.format(keys) if keys else ''}"}


@app.delete("/org/member/{email}", tags=["Org"])
@limiter.limit("30/hour")
def org_remove_member(request: Request, email: str, ctx: dict = Depends(require(Perm.ORG_READ))):
    """Remove a member. Anyone except the owner may remove themselves."""
    org = ctx["org"]
    with db_cursor() as cur:
        member = _find_member(cur, org["id"], email)
        if member["user_id"] == org["owner_id"]:
            raise HTTPException(status_code=400, detail=friendly_error("cannot remove owner"))
        needed = Perm.ADMIN_MANAGE if member["role"] == "admin" else Perm.MEMBER_REMOVE
        if member["user_id"] != ctx["user"]["id"] and not can(ctx["role"], needed):
            raise HTTPException(status_code=403, detail="Your role does not allow this action.")
        # Last, because someone who leaves can no longer reach the organization's rows after it
        keys = _revoke_keys(cur, org["id"], member["user_id"])
        cur.execute("UPDATE plan_tasks SET owner_id = NULL WHERE org_id = %s AND owner_id = %s", (org["id"], member["user_id"]))
        cur.execute("DELETE FROM org_members WHERE id = %s", (member["id"],))
    audit(request, "org.member_remove", ctx["user"], org["id"], f"user:{member['user_id']}")
    return {"message": f"{member['user_email']} removed from '{org['name']}'.{_KEYS_NOTE.format(keys) if keys else ''}"}


@app.get("/org/scans", tags=["Org"])
def org_scans(ctx: dict = Depends(require(Perm.SCAN_READ)), limit: int = Query(100, ge=1, le=200)):
    org = ctx["org"]
    scans = db_get_org_scans(org["id"], limit=limit)
    return {"org_id": org["id"], "org_name": org["name"], "scans": scans, "total": len(scans)}


@app.get("/org/api-keys", tags=["Org"])
def list_api_keys(ctx: dict = Depends(require(Perm.APIKEY_MANAGE))):
    with db_cursor() as cur:
        cur.execute("""SELECT id, name, prefix, created_at, expires_at, last_used_at, revoked_at
                       FROM api_keys WHERE org_id = %s ORDER BY created_at DESC""", (ctx["org"]["id"],))
        return {"api_keys": [dict(r) for r in cur.fetchall()]}


@app.post("/org/api-keys", tags=["Org"], status_code=201)
@limiter.limit("20/hour")
def create_api_key(request: Request, body: ApiKeyRequest, ctx: dict = Depends(require(Perm.APIKEY_MANAGE))):
    sessions.need_fresh(ctx["user"])
    key, prefix, key_hash = org_keys.generate()
    key_id = str(uuid.uuid4())
    with db_cursor() as cur:
        cur.execute("""INSERT INTO api_keys (id, org_id, name, prefix, key_hash, created_by, expires_at)
                       VALUES (%s, %s, %s, %s, %s, %s, NOW() + make_interval(days => %s)) RETURNING expires_at""",
                    (key_id, ctx["org"]["id"], body.name, prefix, key_hash, ctx["user"]["id"], body.expires_in_days))
        expires_at = cur.fetchone()["expires_at"]
    audit(request, "apikey.create", ctx["user"], ctx["org"]["id"], f"key:{key_id}")
    accounts._tell(ctx["user"], f"A new API key for {ctx['org']['name']}", f"The key is called {body.name}. If you did not create it, revoke it on the Team page.", request)
    return {"id": key_id, "name": body.name, "api_key": key, "expires_at": expires_at,
            "message": "Copy this key now. It will not be shown again."}


@app.delete("/org/api-keys/{key_id}", tags=["Org"])
@limiter.limit("60/hour")
def revoke_api_key(request: Request, key_id: str, ctx: dict = Depends(require(Perm.APIKEY_MANAGE))):
    with db_cursor() as cur:
        cur.execute("""UPDATE api_keys SET revoked_at = NOW()
                       WHERE id = %s AND org_id = %s AND revoked_at IS NULL""", (key_id, ctx["org"]["id"]))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="API key not found.")
    audit(request, "apikey.revoke", ctx["user"], ctx["org"]["id"], f"key:{key_id}")
    return {"message": "API key revoked."}


@app.get("/org/audit-log", tags=["Org"])
def org_audit_log(ctx: dict = Depends(require(Perm.AUDIT_READ)),
                  limit: int = Query(100, ge=1, le=500), before: Optional[int] = None,
                  kind: str = Query("", max_length=40), who: str = Query("", max_length=254)):
    return {"events": _events(ctx["org"]["id"], limit, before, kind, who)}


@app.get("/org/audit-log/export", tags=["Org"])
@limiter.limit("10/hour")
def export_audit_log(request: Request, ctx: dict = Depends(require(Perm.AUDIT_READ))):
    """The newest 10,000 events, for your own records or log system."""
    events = _events(ctx["org"]["id"], 10_001)
    audit(request, "org.audit_export", ctx["user"], ctx["org"]["id"])
    return {"events": events[:10_000], "more": len(events) > 10_000}


def _events(org_id: str, limit: int, before: Optional[int] = None, kind: str = "", who: str = "") -> list:
    like = lambda text: text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")  # noqa: E731
    with db_cursor() as cur:
        cur.execute("""SELECT a.id, a.at, a.actor_type, a.actor_id, u.email AS actor_email,
                              a.action, a.target, a.outcome, a.ip
                       FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
                       WHERE a.org_id = %s AND (%s::bigint IS NULL OR a.id < %s) AND a.action LIKE %s AND (%s = '' OR lower(COALESCE(u.email, a.actor_type)) LIKE %s) ORDER BY a.id DESC LIMIT %s""",
                    (org_id, before, before, f"{like(kind)}%", who, f"%{like(who)}%", limit))
        return [dict(r) for r in cur.fetchall()]


# ============================================================
# CORE ROUTES
# ============================================================

@app.get("/")
def root():
    return {"message": "QuantumGuard API is running!", "version": "4.0.0",
            "company": brand.COMPANY, "website": brand.SITE,
            "standards": ["NIST FIPS 203", "NIST FIPS 204", "NIST FIPS 205"],
            "db": "postgresql" if db_pool else "memory"}


_db_seen = 0.0


@app.get("/health")
def health():
    """Asks the database at most once an hour while it is well, so an uptime check does not keep it awake."""
    global _db_seen
    if db_pool and (not _db_seen or time.monotonic() - _db_seen > 3600):
        try:
            with system_cursor() as cur:
                cur.execute("SELECT 1")
            _db_seen = time.monotonic()
        except Exception:
            _db_seen = 0.0
            return JSONResponse({"status": "unhealthy", "version": "4.0.0", "db": "unreachable"}, status_code=503)
    return {"status": "healthy", "version": "4.0.0", "tool": "QuantumGuard", "environment": ENVIRONMENT,
            "db": "postgresql" if db_pool else "memory (no DATABASE_URL set)",
            "tenant_isolation": "database" if tenants_isolated else "application only",
            "pqc_handshake_check": "available" if can_verify() else "unavailable: needs OpenSSL 3.5 or later"}


def _code_report(root_dir: str, findings: list, start: float, stats: dict) -> dict:
    """The result block shared by every code scan."""
    score = calculate_score(findings)
    sev, conf = _summarize_findings(findings)
    return {
        "quantum_readiness_score": score,
        "score_explanation":       generate_score_explanation(findings, score),
        "scan_summary":            generate_scan_summary(root_dir, findings, start, stats),
        "total_findings":          len(findings),
        "severity_summary":        sev, "confidence_summary": conf,
        "top_findings":            _build_top_findings(findings),
        "priority_actions":        _build_priority_actions(findings, sev, score),
        "pqc_readiness":           assess_pqc_readiness(root_dir, findings),
        "findings":                findings,
    }


def scan_folder(root_dir: str) -> tuple[dict, list]:
    """Full report for a folder of code: used by scheduled checks and the demo."""
    start, stats = time.time(), {}
    findings = scan_directory(root_dir, stats)
    return _finish(_code_report(root_dir, findings, start, stats), stats), accepted_algorithms(root_dir)


def scan_repository(github_url: str) -> tuple[dict, list]:
    content, _, _ = _download_github_zip(github_url)
    with extracted(content, single_root=True) as root_dir:
        return scan_folder(root_dir)


def _save_code(request: Request, identity: Optional[dict], target: str, kind: str, result: dict, root_dir: str) -> dict:
    """Add the inventory, save the report for signed-in people, and return it with its id."""
    from services.store import code_report
    accepted = accepted_algorithms(root_dir)
    scan_id = _record_scan(request, identity, target, result["quantum_readiness_score"], result["total_findings"],
                           kind, code_report(result, accepted))
    return {**result, "accepted_algorithms": accepted, "scan_id": scan_id}


def _coverage(stats: dict) -> dict:
    return {k: stats[k] for k in ("unresolved", "unresolved_count", "indirect_complete", "complete", "files_scanned", "files_ignored", "skipped", "skipped_count", "folders_skipped", "timed_out", "file_limit_reached")}


def _finish(result: dict, stats: dict) -> dict:
    """Attach what was not read, and say it in words. A partial scan must never look like a clean one."""
    result["coverage"] = _coverage(stats)
    notes = []
    if stats.get("timed_out"):
        notes.append(TIMEOUT_WARNING)
    if stats.get("file_limit_reached"):
        notes.append(f"Only the first {stats['files_scanned']} files were scanned, so the score may be too high.")
    if stats.get("skipped_count"):
        notes.append(f"{stats['skipped_count']} source file(s) were not read, or only partly, so the score may be too high. The report lists them.")
    if stats.get("unresolved_count"):
        notes.append(f"{stats['unresolved_count']} call(s) choose their algorithm in a way we could not follow, for example from a setting. The report lists them: please check these yourself.")
    if stats.get("indirect_complete") is False:
        notes.append("The project was too large to follow every algorithm name through the code, so indirect uses may be missing.")
    if stats.get("files_ignored"):
        notes.append(f"{stats['files_ignored']} file(s) were excluded by .quantumguardignore.")
    if notes:
        result["warning"] = " ".join(notes)
    return result


@app.post("/scan")
@limiter.limit("10/minute")
def scan(request: Request, body: ScanRequest, x_api_key: str = Header(...)):
    """Scan a directory on the server (self-hosted installs only)."""
    if not LOCAL_SCAN_ROOT:
        raise HTTPException(status_code=404, detail="Server path scanning is disabled.")
    if not hmac.compare_digest(x_api_key.encode(), API_KEY.encode()):
        audit(request, "scan.local", outcome="denied")
        raise HTTPException(status_code=401, detail="Invalid API key")
    allowed = os.path.realpath(LOCAL_SCAN_ROOT)
    target = os.path.realpath(os.path.join(allowed, body.directory))
    if (target != allowed and not target.startswith(allowed + os.sep)) or not os.path.isdir(target):
        raise HTTPException(status_code=404, detail=friendly_error("Directory not found"))
    start, stats = time.time(), {}
    with api_errors("scan"):
        findings = scan_directory(target, stats)
        audit(request, "scan.local", target=os.path.relpath(target, allowed))
        return _finish(_code_report(target, findings, start, stats), stats)


@app.post("/public-scan-zip")
@limiter.limit("3/minute")
@scan_quota
def public_scan_zip(request: Request, file: UploadFile = File(...),
                    identity: Optional[dict] = Depends(get_optional_identity)):
    start, stats = time.time(), {}
    with api_errors("public_scan_zip"), extracted(_read_upload(file)) as root_dir:
        findings = scan_directory(root_dir, stats)
        report = _code_report(root_dir, findings, start, stats)
        return _save_code(request, identity, (file.filename or "upload.zip")[:200], "zip",
                          _finish({"filename": file.filename, **report}, stats), root_dir)


@app.post("/scan-github")
@limiter.limit("20/minute")
@scan_quota
def scan_github(request: Request, body: GitScanRequest,
                identity: Optional[dict] = Depends(get_optional_identity)):
    start, stats = time.time(), {}
    with api_errors("scan_github"):
        content, owner, repo = _download_github_zip(body.github_url, body.github_token)
        with extracted(content, single_root=True) as root_dir:
            findings = scan_directory(root_dir, stats)
            report = _code_report(root_dir, findings, start, stats)
            return _save_code(request, identity, f"{owner}/{repo}", "github", _finish({
                "github_url": body.github_url, "repo": f"{owner}/{repo}", **report,
                "meta": {"tool": "QuantumGuard v4.0.0",
                         "standards": ["NIST FIPS 203", "NIST FIPS 204", "NIST FIPS 205"],
                         "company": brand.COMPANY,
                         "website": brand.SITE},
            }, stats), root_dir)


@app.post("/scan-dependencies")
@limiter.limit("10/minute")
@scan_quota
def scan_dependencies_endpoint(request: Request, body: GitScanRequest,
                               identity: Optional[dict] = Depends(get_optional_identity)):
    """Flag quantum-vulnerable libraries in package manifests, plus a code scan."""
    start, stats = time.time(), {}
    with api_errors("scan_dependencies"):
        content, owner, repo = _download_github_zip(body.github_url, body.github_token)
        with extracted(content, single_root=True) as root_dir:
            dep_result = scan_dependencies(root_dir)
            code_findings = scan_directory(root_dir, stats)
            code_score = calculate_score(code_findings)

            # Penalty per vulnerable dependency, capped per severity
            sev = dep_result["severity_summary"]
            dep_penalty = (min(sev.get("CRITICAL", 0) * 15, 40) +
                           min(sev.get("HIGH", 0) * 8, 24) +
                           min(sev.get("MEDIUM", 0) * 3, 9))
            combined_score = max(0, code_score - dep_penalty)
            _record_scan(request, identity, f"{owner}/{repo}", combined_score,
                         len(code_findings) + dep_result["vulnerable_count"], "dependency")
            return _finish({
                "github_url":     body.github_url,
                "repo":           f"{owner}/{repo}",
                "quantum_readiness_score": combined_score,
                "code_score":              code_score,
                "dependency_penalty":      dep_penalty,
                "dependency_scan":         dep_result,
                "dependency_score_explanation": generate_dependency_score_explanation(dep_result),
                "dependency_summary":      generate_dependency_summary(dep_result),
                "total_code_findings":     len(code_findings),
                "code_score_explanation":  generate_score_explanation(code_findings, code_score),
                "code_scan_summary":       generate_scan_summary(root_dir, code_findings, start, stats),
                "code_findings":           code_findings[:50],
                "meta": {
                    "tool":      "QuantumGuard Dependency Scanner v1.0",
                    "standards": ["NIST FIPS 203", "NIST FIPS 204", "NIST FIPS 205"],
                    "company":   brand.COMPANY,
                    "website":   brand.SITE,
                },
            }, stats)


@app.post("/check-agility")
@limiter.limit("10/minute")
@scan_quota
def check_agility(request: Request, body: GitScanRequest,
                  identity: Optional[dict] = Depends(get_optional_identity)):
    with api_errors("check_agility"):
        content, owner, repo = _download_github_zip(body.github_url, body.github_token)
        with extracted(content, single_root=True) as root_dir:
            result = check_crypto_agility(root_dir)
        return {**result, "repo": f"{owner}/{repo}", "github_url": body.github_url}


@app.post("/analyze-tls")
@limiter.limit("10/minute")
def analyze_tls(request: Request, body: TLSRequest,
                identity: Optional[dict] = Depends(get_optional_identity)):
    with api_errors("analyze_tls"):
        from services.store import tls_report
        result = _analyze_tls_domain(body.domain)
        scan_id = _record_scan(request, identity, result["domain"], result["tls_score"], len(result["issues"]), "tls", tls_report(result))
        return {**result, "scan_id": scan_id}


@app.post("/unified-risk")
@limiter.limit("5/minute")
@scan_quota
def unified_risk(request: Request, body: UnifiedRiskRequest,
                 identity: Optional[dict] = Depends(get_optional_identity)):
    if calculate_unified_quantum_risk is None:
        raise HTTPException(status_code=500, detail=friendly_error("unified_risk_engine.py not found"))
    start, stats = time.time(), {}
    with api_errors("unified_risk"):
        content, owner, repo = _download_github_zip(body.github_url, body.github_token)
        with extracted(content, single_root=True) as root_dir:
            findings = scan_directory(root_dir, stats)
            report = _code_report(root_dir, findings, start, stats)
            agility_result = check_crypto_agility(root_dir)
        tls_result = tls_error = None
        if body.domain:
            try:
                tls_result = _analyze_tls_domain(body.domain)
            except (BlockedTarget, TLSCheckError) as exc:
                tls_error = friendly_error(str(exc))
        _record_scan(request, identity, f"{owner}/{repo}", report["quantum_readiness_score"],
                     len(findings), "unified")
        return _finish({
            "repo": f"{owner}/{repo}", "github_url": body.github_url, "domain": body.domain,
            "unified_risk": calculate_unified_quantum_risk(
                findings=findings, agility_result=agility_result, tls_result=tls_result),
            "scanner_result":  {**report, "findings": findings[:100]},
            "agility_result":  agility_result,
            "tls_result":      tls_result,
            "tls_error":       tls_error,
            "finding_summary": {"total": len(findings), "severity_summary": report["severity_summary"]},
            "top_findings":    report["top_findings"],
            "meta": {"tool": "QuantumGuard Unified Risk Engine v4.0.0",
                     "company": brand.COMPANY},
        }, stats)


@app.post("/ai-fix")
@limiter.limit("10/minute")
def ai_fix(request: Request, body: AIFixRequest):
    """Rule-based fix template for a finding (no AI model is called)."""
    finding = body.finding
    if not finding:
        raise HTTPException(status_code=400, detail="Finding required")
    vuln, code, replacement, severity = (
        str(finding.get(k) or "")[:2000] for k in ("vulnerability", "code", "replacement", "severity"))
    fix = fix_template(vuln, code, replacement, severity)
    return {"fix": fix, "vulnerability": vuln, "replacement": replacement}


_badge_cache: dict[str, tuple[float, tuple[Optional[int], bool]]] = {}


def _badge_score(owner: str, repo: str) -> tuple[Optional[int], bool]:
    """Score for the badge and whether every file was read, cached for an hour: badges load on every README view."""
    name = f"{owner}/{repo}".lower()
    cached = _badge_cache.get(name)
    if cached and cached[0] > time.monotonic():
        return cached[1]
    try:
        content, _, _ = _download_github_zip(f"https://github.com/{owner}/{repo}")
        with extracted(content, single_root=True) as root_dir:
            stats: dict = {}
            score, ttl = (calculate_score(scan_directory(root_dir, stats)), stats["complete"]), 3600
    except Exception:
        score, ttl = (None, False), 300
    if len(_badge_cache) > 1000:
        _badge_cache.clear()
    _badge_cache[name] = (time.monotonic() + ttl, score)
    return score


@app.get("/badge/{owner}/{repo}")
@limiter.limit("30/minute")
def get_badge(request: Request, owner: str, repo: str):
    score, whole = _badge_score(owner, repo)
    if score is None: color = "#6b7280"; lc = "#4b5563"; rt = "unknown"
    elif not whole:   color = "#6b7280"; lc = "#4b5563"; rt = f"{score}/100 partial scan"
    elif score >= 80: color = "#16a34a"; lc = "#15803d"; rt = f"{score}/100"
    elif score >= 50: color = "#d97706"; lc = "#b45309"; rt = f"{score}/100"
    else:             color = "#dc2626"; lc = "#b91c1c"; rt = f"{score}/100"
    lt = "QuantumGuard"; lw = len(lt) * 7 + 20; rw = len(rt) * 7 + 20; tw = lw + rw
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="20">'
           f'<g><rect width="{lw}" height="20" fill="{lc}"/>'
           f'<rect x="{lw}" width="{rw}" height="20" fill="{color}"/></g>'
           f'<g fill="#fff" text-anchor="middle" font-family="DejaVu Sans,sans-serif" font-size="11">'
           f'<text x="{lw // 2}" y="14">{lt}</text><text x="{lw + rw // 2}" y="14">{rt}</text>'
           f'</g></svg>')
    return Response(content=svg, media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=3600"})


@app.post("/export-cbom")
@limiter.limit("10/minute")
@scan_quota
def export_cbom(request: Request, body: GitScanRequest,
                identity: Optional[dict] = Depends(get_optional_identity)):
    with api_errors("export_cbom"):
        content, owner, repo = _download_github_zip(body.github_url, body.github_token)
        with extracted(content, single_root=True) as root_dir:
            stats: dict = {}
            findings = scan_directory(root_dir, stats)
            readiness, accepted = assess_pqc_readiness(root_dir, findings), accepted_algorithms(root_dir)
        return generate_cbom(findings, repo=f"{owner}/{repo}", score=calculate_score(findings), readiness=readiness, accepted=accepted, coverage=stats)


@app.post("/export-cbom-zip")
@limiter.limit("5/minute")
@scan_quota
def export_cbom_zip(request: Request, file: UploadFile = File(...),
                    identity: Optional[dict] = Depends(get_optional_identity)):
    with api_errors("export_cbom_zip"), extracted(_read_upload(file)) as root_dir:
        stats: dict = {}
        findings = scan_directory(root_dir, stats)
        return generate_cbom(findings, repo=file.filename, score=calculate_score(findings),
                             readiness=assess_pqc_readiness(root_dir, findings), accepted=accepted_algorithms(root_dir), coverage=stats)


# ============================================================
# BILLING
# ============================================================
# Who is paying is decided only by the verified token plus the user_id that THIS server
# wrote into Stripe metadata at checkout. E-mail is never used to find a customer: sign-up
# does not prove ownership of an address.

ACTIVE_STATUSES = {"active", "trialing", "past_due"}


def _need_stripe() -> None:
    if stripe is None or not stripe.api_key:
        raise HTTPException(status_code=503, detail="Billing not configured")


def _metadata_user(obj) -> Optional[str]:
    metadata = obj.get("metadata") if hasattr(obj, "get") else getattr(obj, "metadata", None)
    return (metadata or {}).get("user_id")


def _set_plan(user_id: str, plan: str, customer_id: Optional[str] = None) -> bool:
    """Store the plan. False if there is no such account."""
    written = False
    if db_pool is not None:
        with system_cursor() as cur:
            cur.execute("""UPDATE users SET plan = %s, stripe_customer_id = COALESCE(%s, stripe_customer_id)
                           WHERE id = %s""", (plan, customer_id, user_id))
            written = cur.rowcount > 0
    return written


def _customer_id(account: dict) -> Optional[str]:
    return account.get("stripe_customer_id")


def _owned_subscriptions(account: dict, customer_id: Optional[str]) -> list:
    """The customer's subscriptions that were really bought by this account, confirmed against Stripe."""
    if not customer_id:
        return []
    subs = stripe.Subscription.list(customer=customer_id, status="all", limit=20).data
    return [s for s in subs if _metadata_user(s) == account["id"]]


@app.post("/create-checkout-session")
@limiter.limit("5/minute")
def create_checkout_session(request: Request, body: BillingBody, account: dict = Depends(get_current_user)):
    if not BILLING_ENABLED:
        raise HTTPException(status_code=403, detail="QuantumGuard is free during the beta. There is nothing to buy.")
    _need_stripe()
    try:
        session = stripe.checkout.Session.create(
            payment_method_types=["card"],
            line_items=[{"price": STRIPE_PRO_PRICE_ID, "quantity": 1}],
            mode="subscription",
            success_url=f"{brand.site_for(request)}?checkout=success&session_id={{CHECKOUT_SESSION_ID}}",
            cancel_url=f"{brand.site_for(request)}?checkout=cancel",
            customer_email=account["email"] or None,
            metadata={"user_id": account["id"]},
            subscription_data={"metadata": {"user_id": account["id"]}},
        )
    except Exception as exc:
        raise _server_error("create_checkout_session", exc)
    audit(request, "billing.checkout_start", account)
    return {"url": session.url}


@app.post("/stripe-webhook")
async def stripe_webhook(request: Request):
    # An empty secret would make every signature forgeable, so refuse to run without one.
    if stripe is None or not STRIPE_WEBHOOK_SECRET:
        raise HTTPException(status_code=503, detail="Billing not configured")
    payload = await request.body()
    try:
        event = stripe.Webhook.construct_event(
            payload, request.headers.get("stripe-signature", ""), STRIPE_WEBHOOK_SECRET)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid webhook signature")
    return await run_in_threadpool(_apply_stripe_event, request, event)


def _apply_stripe_event(request: Request, event) -> dict:
    kind, data = event["type"], event["data"]["object"]
    if billing.apply_event(request, kind, data):
        return {"received": True}
    if kind == "checkout.session.completed":
        plan = "pro" if data.get("payment_status") in ("paid", "no_payment_required") else None
    elif kind == "customer.subscription.updated":
        plan = "pro" if data.get("status") in ACTIVE_STATUSES else "free"
    elif kind in ("customer.subscription.deleted", "customer.subscription.paused"):
        plan = "free"
    else:
        plan = None
    user_id = _metadata_user(data)
    if plan is None or not user_id:
        return {"received": True}
    if not _set_plan(user_id, plan, data.get("customer")):
        # A non-2xx answer makes Stripe retry, so a paid upgrade is not lost.
        logger.error("Stripe %s: no account store accepted the plan change", kind)
        raise HTTPException(status_code=503, detail="Plan could not be stored")
    audit(request, "billing.plan_change", {"id": "stripe", "kind": "system"}, target=f"user:{user_id} plan:{plan}")
    return {"received": True}


@app.post("/refresh-plan")
@limiter.limit("10/minute")
def refresh_plan(request: Request, body: BillingBody, account: dict = Depends(get_current_user)):
    """Confirm the plan with Stripe after checkout, without waiting for the webhook."""
    if stripe is None or not stripe.api_key:
        return {"plan": "free", "source": "stripe_not_configured"}
    try:
        customer_id = _customer_id(account)
        if body.session_id:
            session = stripe.checkout.Session.retrieve(body.session_id)
            if _metadata_user(session) != account["id"]:
                audit(request, "billing.refresh_plan", account, outcome="denied")
                raise HTTPException(status_code=403, detail="That checkout belongs to another account.")
            customer_id = session.customer or customer_id
        if any(s.status in ACTIVE_STATUSES for s in _owned_subscriptions(account, customer_id)):
            _set_plan(account["id"], "pro", customer_id)
            return {"plan": "pro", "source": "stripe"}
        return {"plan": "free", "source": "no_active_subscription"}
    except HTTPException:
        raise
    except Exception as exc:
        raise _server_error("refresh_plan", exc)


@app.post("/customer-portal")
@limiter.limit("5/minute")
def customer_portal(request: Request, body: BillingBody, account: dict = Depends(get_current_user)):
    _need_stripe()
    try:
        customer_id = _customer_id(account)
        if not _owned_subscriptions(account, customer_id):
            raise HTTPException(status_code=404, detail="No billing record found")
        portal = stripe.billing_portal.Session.create(customer=customer_id, return_url=brand.site_for(request))
    except HTTPException:
        raise
    except Exception as exc:
        raise _server_error("customer_portal", exc)
    audit(request, "billing.portal_open", account)
    return {"url": portal.url}


@app.post("/billing-info")
@limiter.limit("10/minute")
def billing_info(request: Request, body: BillingBody, account: dict = Depends(get_current_user)):
    """Plan, next billing date and usage for the billing page."""
    result: dict = {
        "plan": account.get("plan") or "free", "next_billing_date": None,
        "scans_today": 0, "total_scans": account.get("scan_count") or 0,
        "scans_limit": DAILY_SCANS["free"], "subscription_status": None,
    }
    if stripe is not None and stripe.api_key:
        try:
            for sub in _owned_subscriptions(account, _customer_id(account)):
                if sub.status in ACTIVE_STATUSES:
                    result.update(plan="pro", subscription_status=sub.status, scans_limit=-1,
                                  next_billing_date=getattr(sub, "current_period_end", None))
                    break
        except Exception as exc:
            logger.warning("billing_info stripe error: %s", type(exc).__name__)
    return result


# ── Ratings ──────────────────────────────────────────────────
_ratings_memory: list = []


@app.post("/rate")
@limiter.limit("20/minute")
def submit_rating(request: Request, body: RateRequest,
                  identity: Optional[dict] = Depends(get_optional_identity)):
    if not 1 <= body.rating <= 5:
        raise HTTPException(status_code=400, detail="Rating must be between 1 and 5")
    record_id = str(uuid.uuid4())
    if db_pool is None:
        _ratings_memory.append({"id": record_id, "rating": body.rating})
        del _ratings_memory[:-1000]
    else:
        with api_errors("submit_rating"), system_cursor() as cur:
            cur.execute("INSERT INTO scan_ratings (id, user_id, scan_id, rating, comment) VALUES (%s, %s, %s, %s, %s)",
                        (record_id, identity["id"] if identity else None, body.scan_id, body.rating, body.comment))
    return {"ok": True, "id": record_id}


@app.get("/ratings/summary")
@limiter.limit("60/minute")
def ratings_summary(request: Request):
    if db_pool is None:
        ratings = [r["rating"] for r in _ratings_memory]
        return {"avg_rating": round(sum(ratings) / len(ratings), 1) if ratings else 0.0, "total": len(ratings)}
    with api_errors("ratings_summary"), system_cursor() as cur:
        cur.execute("SELECT ROUND(AVG(rating)::numeric, 1) AS avg_rating, COUNT(*) AS total FROM scan_ratings")
        row = cur.fetchone()
        return {"avg_rating": float(row["avg_rating"] or 0), "total": row["total"]}


# ============================================================
# SERVICES
# ============================================================
# Imported last: they add their endpoints to `app` and use the helpers defined above.

from core import mailer, sessions  # noqa: E402
from services import accounts, assets, billing, business, collectors, estate, integrations, plan, risk, scans, sso, support  # noqa: E402,F401

app.add_exception_handler(sessions.Reauth, _ask_again)
