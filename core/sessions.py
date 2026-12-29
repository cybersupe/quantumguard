"""Signed-in sessions, kept on the server so that they can end: when idle, after a day, or at once.

Browsers hold the session only in an HttpOnly cookie that page scripts cannot read. Programs may ask for a token
instead. Limits follow NIST SP 800-63B-4 for two-step accounts and apply to everyone: one hour idle, 24 hours in all.
"""

import datetime
import hashlib
import os
import uuid
from typing import Optional

from fastapi import HTTPException, Request

import api
from core.ratelimit import client_ip

IDLE = datetime.timedelta(minutes=int(os.getenv("SESSION_IDLE_MINUTES", "60")))
WHOLE = datetime.timedelta(hours=int(os.getenv("SESSION_HOURS", "24")))
FRESH = datetime.timedelta(minutes=10)
MAX_FAILURES, WINDOW = 10, datetime.timedelta(minutes=15)
AUDIENCE = "quantumguard-session"
LOCAL = os.getenv("ENVIRONMENT", "production") in ("development", "test")
COOKIE = "qg_session" if LOCAL else "__Host-qg_session"         # __Host-: only over HTTPS and only for this exact host
_memory: dict[str, dict] = {}                                   # only without a database, in development


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def start(user_id: str, request: Request, how: str) -> str:
    sid, now = str(uuid.uuid4()), _now()
    if api.db_pool is None:
        _memory[sid] = {"id": sid, "user_id": user_id, "last_seen_at": now, "auth_at": now, "expires_at": now + WHOLE, "how": how}
        return sid
    with api.system_cursor() as cur:
        cur.execute("INSERT INTO sessions (id, user_id, how, expires_at, ip, device) VALUES (%s, %s, %s, NOW() + %s, %s, %s)",
                    (sid, user_id, how, WHOLE, client_ip(request), (request.headers.get("user-agent") or "")[:200]))
    return sid


_BROWSERS = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))
_SYSTEMS = (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"), ("Mac OS", "Mac"), ("Linux", "Linux"))


def device_name(agent: str) -> str:
    """"Chrome on Windows". A label only: a browser can claim anything."""
    parts = [next((name for mark, name in kind if mark in (agent or "")), "") for kind in (_BROWSERS, _SYSTEMS)]
    return " on ".join(p for p in parts if p) or "an unknown device"


def new_place(user_id: str, sid: str) -> Optional[dict]:
    """This session, if the person has signed in before but never from this address or this kind of device."""
    if api.db_pool is None:
        return None
    with api.system_cursor() as cur:
        cur.execute("SELECT id, ip, device FROM sessions WHERE user_id = %s ORDER BY created_at DESC LIMIT 200", (user_id,))
        rows = [dict(r) for r in cur.fetchall()]
    now, before = next((r for r in rows if r["id"] == sid), None), [r for r in rows if r["id"] != sid]
    if not now or not before or any(r["ip"] == now["ip"] or device_name(r["device"]) == device_name(now["device"]) for r in before):
        return None
    return now


def check(sid: str, user_id: str) -> Optional[dict]:
    """The session if it is still alive. Using it keeps it from going idle, but never past its last hour."""
    if api.db_pool is None:
        row = _memory.get(sid)
        if not row or row["user_id"] != user_id or row["expires_at"] < _now() or row["last_seen_at"] < _now() - IDLE:
            return None
        row["last_seen_at"] = _now()
        return row
    with api.system_cursor() as cur:
        cur.execute("""SELECT id, how, auth_at, expires_at, last_seen_at < NOW() - INTERVAL '1 minute' AS stale FROM sessions
                       WHERE id = %s AND user_id = %s AND ended_at IS NULL AND expires_at > NOW() AND last_seen_at > NOW() - %s""", (sid, user_id, IDLE))
        row = cur.fetchone()
        if row and row["stale"]:
            cur.execute("UPDATE sessions SET last_seen_at = NOW() WHERE id = %s AND ended_at IS NULL", (sid,))
    return dict(row) if row else None


def end(user_id: str, only: Optional[str] = None, keep: Optional[str] = None) -> int:
    """End one session, or all of a person's, optionally except the one in use."""
    if api.db_pool is None:
        gone = [k for k, s in _memory.items() if s["user_id"] == user_id and (not only or k == only) and k != keep]
        for k in gone:
            del _memory[k]
        return len(gone)
    with api.system_cursor() as cur:
        cur.execute("""UPDATE sessions SET ended_at = NOW() WHERE user_id = %(u)s AND ended_at IS NULL
                       AND (%(only)s::text IS NULL OR id = %(only)s) AND (%(keep)s::text IS NULL OR id <> %(keep)s)""", {"u": user_id, "only": only, "keep": keep})
        return cur.rowcount


def confirmed(sid: str) -> None:
    """The person has just proven again who they are."""
    if api.db_pool is None:
        _memory[sid]["auth_at"] = _now()
        return
    with api.system_cursor() as cur:
        cur.execute("UPDATE sessions SET auth_at = NOW() WHERE id = %s", (sid,))


class Reauth(HTTPException):
    def __init__(self):
        super().__init__(status_code=403, detail="Please confirm that it is you, then try again.")


def is_fresh(user: dict) -> bool:
    return user["session"]["auth_at"] > _now() - FRESH


def need_fresh(user: dict) -> None:
    """Sensitive steps need a sign-in from the last ten minutes, so an unattended or stolen session cannot take them."""
    if not is_fresh(user):
        raise Reauth()


# ── Guessing passwords ───────────────────────────────────────

def _failure_key(email: str, request: Request) -> str:
    """Counted per account. An address the person has signed in from before has its own count, so that a stranger's
    guesses cannot lock them out."""
    ip = client_ip(request)
    with api.system_cursor() as cur:
        cur.execute("SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email = %s AND s.ip = %s LIMIT 1", (email, ip))
        known = cur.fetchone()
    return hashlib.sha256(f"{email}|{ip if known else 'anywhere'}".encode()).hexdigest()


def refuse_guessing(email: str, request: Request) -> None:
    if api.db_pool is None:
        return
    key = _failure_key(email, request)
    with api.system_cursor() as cur:
        cur.execute("SELECT 1 FROM auth_failures WHERE key = %s AND failures >= %s AND since > NOW() - %s", (key, MAX_FAILURES, WINDOW))
        if cur.fetchone():
            raise HTTPException(status_code=429, detail="Too many wrong passwords for this account. Try again in 15 minutes, or reset your password.")


def count_failure(email: str, request: Request) -> None:
    if api.db_pool is None:
        return
    key = _failure_key(email, request)
    with api.system_cursor() as cur:
        cur.execute("""INSERT INTO auth_failures (key) VALUES (%s) ON CONFLICT (key) DO UPDATE
                       SET failures = CASE WHEN auth_failures.since > NOW() - %s THEN auth_failures.failures + 1 ELSE 1 END,
                           since = CASE WHEN auth_failures.since > NOW() - %s THEN auth_failures.since ELSE NOW() END""", (key, WINDOW, WINDOW))


def forget_failures(email: str, request: Request) -> None:
    if api.db_pool is None:
        return
    key = _failure_key(email, request)
    with api.system_cursor() as cur:
        cur.execute("DELETE FROM auth_failures WHERE key = %s", (key,))
