"""E-mail verification, password reset, Google sign-in, two-step sign-in, and leaving."""

import datetime
import hashlib
import secrets
import time
import uuid
from typing import Optional

import jwt
from fastapi import BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, Field

import api
from api import app, audit, get_current_user, limiter, system_cursor as db_cursor      # accounts are above tenants
from core import brand, mailer, sessions, tokens, totp
from core.migrations import LOCKED_HASH
from core.ratelimit import client_ip

HOURS = {"verify": 48, "reset": 1}


def need_db() -> None:
    if api.db_pool is None:
        raise HTTPException(status_code=503, detail="This needs a database, which is not connected.")


def not_demo(user: dict) -> None:
    if user.get("is_demo"):
        raise HTTPException(status_code=403, detail="This is the shared demo account, so this setting cannot be changed.")


def need_verified(user: dict) -> None:
    """Sharing data with others needs a proven address, always. Without outgoing e-mail, Google sign-in is the only proof."""
    if not user.get("email_verified_at"):
        raise HTTPException(status_code=403, detail="Confirm your e-mail address first. We can send the link again from Settings." if mailer.configured() else
                            "Your e-mail address must be confirmed first. We cannot send e-mail yet, but signing in with Google for the same address confirms it.")


def password_hash(user: dict) -> str:
    """The hash to check. With two-step sign-in on, the usual column is locked: see core/migrations.py."""
    return user.get("mfa_password_hash") or user["hashed_password"]


def set_password(cur, user_id: str, new_hash: str) -> None:
    cur.execute("""UPDATE users SET mfa_password_hash = CASE WHEN totp_enabled_at IS NULL THEN NULL ELSE %(h)s END,
                          hashed_password = CASE WHEN totp_enabled_at IS NULL THEN %(h)s ELSE hashed_password END WHERE id = %(u)s""", {"h": new_hash, "u": user_id})


def drop_two_step(cur, user_id: str) -> None:
    cur.execute("""UPDATE users SET hashed_password = COALESCE(mfa_password_hash, hashed_password), mfa_password_hash = NULL,
                          totp_secret = NULL, totp_enabled_at = NULL, recovery_hashes = '{}' WHERE id = %s""", (user_id,))


def google_linked(user_id: str) -> bool:
    if api.db_pool is None:
        return False
    with db_cursor() as cur:
        cur.execute("SELECT 1 FROM identities WHERE user_id = %s AND provider = 'google'", (user_id,))
        return cur.fetchone() is not None


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _new_token(user_id: str, purpose: str) -> str:
    token = secrets.token_urlsafe(32)
    with db_cursor() as cur:
        cur.execute("DELETE FROM email_tokens WHERE user_id = %s AND purpose = %s", (user_id, purpose))
        cur.execute("INSERT INTO email_tokens (token_hash, user_id, purpose, expires_at) VALUES (%s, %s, %s, NOW() + make_interval(hours => %s))",
                    (_digest(token), user_id, purpose, HOURS[purpose]))
    return token


def _use_token(cur, token: str, purpose: str) -> str:
    cur.execute("""UPDATE email_tokens SET used_at = NOW()
                   WHERE token_hash = %s AND purpose = %s AND used_at IS NULL AND expires_at > NOW() RETURNING user_id""",
                (_digest(token), purpose))
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=400, detail="This link has expired or was already used. Ask for a new one.")
    return row["user_id"]


# The token travels in the fragment (#), which browsers do not send to servers or in Referer headers.
def send_verification(user: dict, site: str = "") -> bool:
    if api.db_pool is None or not mailer.configured():
        return False
    link = f"{site or mailer.SITE}/verify-email#token={_new_token(user['id'], 'verify')}"
    return mailer.send(user["email"], "Confirm your e-mail address",
                       ["Confirm this address to join an organization and turn on monitoring.",
                        "The link works for 48 hours. If you did not create an account, ignore this message."],
                       ("Confirm address", link))


def _send_reset(user: dict, site: str = "") -> None:
    link = f"{site or mailer.SITE}/reset-password#token={_new_token(user['id'], 'reset')}"
    mailer.send(user["email"], "Choose a new password",
                ["Someone asked to reset the password for this address. The link works for one hour.",
                 "If it was not you, ignore this message. Your password has not changed."], ("Choose a new password", link))


class TokenBody(BaseModel):
    token: str = Field(min_length=20, max_length=200)

class ForgotBody(BaseModel):
    email: str = Field(max_length=254)

class ResetBody(TokenBody):
    password: str = Field(min_length=8, max_length=128)

class GoogleBody(BaseModel):
    id_token: str = Field(max_length=8000)

class CodeBody(BaseModel):
    code: str = Field(min_length=6, max_length=20)

class MfaLoginBody(CodeBody):
    mfa_token: str = Field(max_length=2000)

class PasswordBody(BaseModel):
    password: str = Field("", max_length=128)

class DeleteBody(PasswordBody):
    confirm: str = Field(max_length=254)

class LinkBody(PasswordBody):
    link_token: str = Field(max_length=2000)

class MfaOffBody(CodeBody, PasswordBody):
    pass

class ReauthBody(BaseModel):
    password: Optional[str] = Field(None, max_length=128)
    id_token: Optional[str] = Field(None, max_length=8000)
    code: Optional[str] = Field(None, max_length=20)

class OldScan(BaseModel):
    target: str = Field(max_length=300)
    score: int = Field(ge=0, le=100)
    findings: int = Field(ge=0, le=1_000_000)
    created_at: datetime.datetime

class HistoryBody(BaseModel):
    scans: list[OldScan] = Field(max_length=200)

class ProfileBody(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=100)
    email_alerts: Optional[bool] = None


@app.post("/auth/verify-email", tags=["Auth"])
@limiter.limit("30/hour")
def verify_email(request: Request, body: TokenBody, user: dict = Depends(get_current_user)):
    """The link works only for the person signed in to that account. Otherwise someone could register
    an address they do not own and wait for its owner to press the link."""
    need_db()
    with db_cursor() as cur:
        user_id = _use_token(cur, body.token, "verify")
        if user_id != user["id"]:
            raise HTTPException(status_code=403, detail="This link belongs to another account. Sign in to that account, then open the link again.")
        cur.execute("UPDATE users SET email_verified_at = COALESCE(email_verified_at, NOW()) WHERE id = %s", (user_id,))
    audit(request, "auth.email_verified", {"id": user_id})
    return {"message": "Your e-mail address is confirmed."}


@app.post("/auth/resend-verification", tags=["Auth"])
@limiter.limit("5/hour")
def resend_verification(request: Request, user: dict = Depends(get_current_user)):
    need_db()
    if user.get("email_verified_at"):
        return {"message": "Your e-mail address is already confirmed."}
    if not send_verification(user, brand.site_for(request)):
        raise HTTPException(status_code=503, detail="We cannot send e-mail right now. Please try again later.")
    return {"message": f"We sent a link to {user['email']}."}


@app.post("/auth/forgot-password", tags=["Auth"])
@limiter.limit("5/hour")
def forgot_password(request: Request, body: ForgotBody, tasks: BackgroundTasks):
    need_db()
    if not mailer.configured():
        raise HTTPException(status_code=503, detail=f"We cannot send e-mail yet, so passwords cannot be reset online. Write to {brand.SUPPORT}.")
    user = api.db_get_user(body.email.lower().strip())
    if user and not user.get("is_demo"):
        tasks.add_task(_send_reset, user, brand.site_for(request))      # after the answer, so timing reveals nothing
    audit(request, "auth.reset_requested", user)
    return {"message": "If that address has an account, we have sent it a link."}


@app.post("/auth/reset-password", tags=["Auth"])
@limiter.limit("10/hour")
def reset_password(request: Request, body: ResetBody):
    need_db()
    with db_cursor() as cur:
        user_id = _use_token(cur, body.token, "reset")
        # Receiving the mail also proves the address. Every old session ends.
        cur.execute("SELECT email_verified_at FROM users WHERE id = %s FOR UPDATE", (user_id,))
        if cur.fetchone()["email_verified_at"] is None:
            drop_two_step(cur, user_id)      # set up by someone who had not proven the address
        set_password(cur, user_id, api.hash_password(body.password))
        cur.execute("UPDATE sessions SET ended_at = NOW() WHERE user_id = %s AND ended_at IS NULL", (user_id,))
        cur.execute("""UPDATE users SET password_set = TRUE, token_version = token_version + 1,
                              email_verified_at = COALESCE(email_verified_at, NOW()) WHERE id = %s""", (user_id,))
    audit(request, "auth.password_reset", {"id": user_id})
    _tell(api.db_get_user_by_id(user_id), "Your password was changed", f"It was changed with a link from an e-mail. Every device was signed out. {NOT_YOU}", request)
    return {"message": "Your password is changed. Sign in with the new one."}


# ── Google ───────────────────────────────────────────────────

def _google_claims(id_token: str) -> dict:
    """Check a Google sign-in made in the last ten minutes. `subject` is Google's own, unchanging id."""
    need_db()
    if not api._firebase_auth:
        raise HTTPException(status_code=503, detail="Google sign-in is not set up on this server.")
    try:
        claims = api.fb_auth.verify_id_token(id_token, check_revoked=api._firebase_ready)
        subject = claims["firebase"]["identities"]["google.com"][0]
        if claims["firebase"]["sign_in_provider"] != "google.com" or time.time() - claims["auth_time"] > 600:
            raise ValueError
    except Exception:
        raise HTTPException(status_code=401, detail="Google sign-in failed. Please try again.")
    email = (claims.get("email") or "").lower().strip()
    if not email or not claims.get("email_verified"):
        raise HTTPException(status_code=403, detail="Google has not confirmed this e-mail address.")
    return {"subject": subject, "email": email, "name": claims.get("name")}


def _link_google(cur, user_id: str, subject: str) -> None:
    cur.execute("INSERT INTO identities (provider, subject, user_id) VALUES ('google', %s, %s) ON CONFLICT DO NOTHING", (subject, user_id))
    if not cur.rowcount:
        raise HTTPException(status_code=409, detail="This account is linked to a different Google account.")


@app.post("/auth/google", tags=["Auth"])
@limiter.limit("30/hour")
def google_sign_in(request: Request, body: GoogleBody):
    """Exchange a Google (Firebase) ID token for a session.

    A Google account opens the QuantumGuard account it was linked to, whatever its address is today. An existing
    account with a password is linked only after that password has been given once.
    """
    google = _google_claims(body.id_token)
    with db_cursor() as cur:
        cur.execute("SELECT user_id FROM identities WHERE provider = 'google' AND subject = %s", (google["subject"],))
        linked = cur.fetchone()
    if linked:
        return finish_login(request, api.db_get_user_by_id(linked["user_id"]), "google")

    email = google["email"]
    user = api.db_get_user(email)
    if user is None:
        user = {"id": str(uuid.uuid4()), "email": email, "name": (google["name"] or email.split("@")[0])[:100],
                "hashed_password": api.hash_password(secrets.token_urlsafe(32)), "plan": "free", "scan_count": 0,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
        try:
            api.db_create_user(user)
        except api.psycopg2.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="Please try again.")
        with db_cursor() as cur:
            cur.execute("UPDATE users SET password_set = FALSE, email_verified_at = NOW() WHERE id = %s", (user["id"],))
            _link_google(cur, user["id"], google["subject"])
        audit(request, "auth.register_google", user)
    elif user.get("is_demo") or google_linked(user["id"]):
        raise HTTPException(status_code=409, detail="This account is linked to a different Google account.")
    elif not user.get("email_verified_at"):
        # Someone may have registered this address without owning it. Google proves who does,
        # so the unproven password, its sessions and its two-step setup are thrown away.
        with db_cursor() as cur:
            _link_google(cur, user["id"], google["subject"])
            drop_two_step(cur, user["id"])
            set_password(cur, user["id"], api.hash_password(secrets.token_urlsafe(32)))
            cur.execute("UPDATE sessions SET ended_at = NOW() WHERE user_id = %s AND ended_at IS NULL", (user["id"],))
            cur.execute("UPDATE users SET password_set = FALSE, token_version = token_version + 1, email_verified_at = NOW() WHERE id = %s", (user["id"],))
        audit(request, "auth.google_claimed_address", user)
    else:
        # The same address is not enough: it may have moved to another person since. Ask for the password once.
        ticket = tokens.sign({"sub": user["id"], "google": google["subject"], "tv": user["token_version"]}, "quantumguard-link", datetime.timedelta(minutes=10))
        return {"link_required": True, "link_token": ticket, "email": email, "password_set": bool(user.get("password_set"))}
    return finish_login(request, api.db_get_user_by_id(user["id"]), "google")


@app.post("/auth/google/link", tags=["Auth"])
@limiter.limit("20/hour")
def link_google(request: Request, body: LinkBody):
    """Second half of the first Google sign-in to an account that already has a password."""
    need_db()
    try:
        claims = tokens.read(body.link_token, "quantumguard-link", ("google", "tv"))
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="This took too long. Start the Google sign-in again.")
    user = api.db_get_user_by_id(claims["sub"])
    if not user or user["token_version"] != claims["tv"]:
        raise HTTPException(status_code=401, detail="This took too long. Start the Google sign-in again.")
    _confirm_password(request, user, body.password)
    with db_cursor() as cur:
        _link_google(cur, user["id"], claims["google"])
    audit(request, "auth.google_linked", user)
    _tell(user, "Google sign-in was added to your account", f"You can now sign in with Google. {NOT_YOU}", request)
    return finish_login(request, user, "google")


@app.post("/auth/google/unlink", tags=["Auth"])
@limiter.limit("10/hour")
def unlink_google(request: Request, user: dict = Depends(get_current_user)):
    """Stop a Google account from opening this one, and end the other sessions."""
    need_db(), not_demo(user), sessions.need_fresh(user)
    if not user.get("password_set"):
        raise HTTPException(status_code=409, detail="Set a password first, or you could not sign in any more.")
    with db_cursor() as cur:
        cur.execute("DELETE FROM identities WHERE user_id = %s AND provider = 'google'", (user["id"],))
        if not cur.rowcount:
            raise HTTPException(status_code=409, detail="No Google account is linked.")
    sessions.end(user["id"], keep=user["session"]["id"])
    audit(request, "auth.google_unlinked", user)
    _tell(user, "Google sign-in was removed from your account", NOT_YOU, request)
    return {"message": "Google can no longer open this account. Other devices are signed out."}


def _tell(user: dict, subject: str, text: str, request: Optional[Request] = None) -> None:
    """A security message. It cannot be turned off, says when and from where, and never holds a secret."""
    if user.get("is_demo"):
        return
    lines = [text]
    if request is not None:
        now = datetime.datetime.now(datetime.timezone.utc)
        lines.append(f"{now:%B} {now.day}, {now:%Y, %H:%M} UTC, from {client_ip(request)} with {sessions.device_name(request.headers.get('user-agent', ''))}.")
    mailer.later(user["email"], subject, lines, ("Open settings", f"{mailer.SITE}/app/settings"))


NOT_YOU = "If this was not you, choose a new password now and sign out everywhere in Settings."


# ── Sessions ─────────────────────────────────────────────────

@app.get("/auth/sessions", tags=["Auth"])
def list_sessions(user: dict = Depends(get_current_user)):
    need_db(), not_demo(user)
    with db_cursor() as cur:
        cur.execute("""SELECT id, how, created_at, last_seen_at, ip, device, id = %s AS current FROM sessions
                       WHERE user_id = %s AND ended_at IS NULL AND expires_at > NOW() AND last_seen_at > NOW() - %s ORDER BY last_seen_at DESC LIMIT 50""",
                    (user["session"]["id"], user["id"], sessions.IDLE))
        return {"sessions": [dict(r) for r in cur.fetchall()]}


@app.delete("/auth/sessions/{session_id}", tags=["Auth"])
@limiter.limit("60/hour")
def end_session(request: Request, session_id: str, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user)
    if not sessions.end(user["id"], only=session_id):
        raise HTTPException(status_code=404, detail="That session has already ended.")
    audit(request, "auth.session_ended", user)
    return {"message": "That device is signed out."}


@app.post("/auth/reauth", tags=["Auth"])
@limiter.limit("20/hour")
def reauth(request: Request, body: ReauthBody, user: dict = Depends(get_current_user)):
    """Prove again who is at the keyboard, before a sensitive step. Two-step accounts also need a code."""
    need_db(), not_demo(user)
    if body.id_token:
        google = _google_claims(body.id_token)
        with db_cursor() as cur:
            cur.execute("SELECT 1 FROM identities WHERE provider = 'google' AND subject = %s AND user_id = %s", (google["subject"], user["id"]))
            if not cur.fetchone():
                raise HTTPException(status_code=403, detail="That is not the Google account linked here.")
    elif user.get("password_set") and body.password:
        _confirm_password(request, user, body.password)
    else:
        raise HTTPException(status_code=400, detail="Enter your password, or confirm with Google.")
    if user.get("totp_enabled_at"):
        if not body.code:
            raise HTTPException(status_code=400, detail="Enter a code from your authenticator app as well.")
        _check_code(user["id"], body.code)
    sessions.confirmed(user["session"]["id"])
    audit(request, "auth.reauth", user)
    return {"message": "Thank you."}


# ── Two-step sign-in ─────────────────────────────────────────

def finish_login(request: Request, user: dict, how: str = "password") -> dict:
    """A session, or a request for the second step."""
    sso.refuse_other_ways(request, user)
    if user.get("totp_enabled_at"):
        ticket = tokens.sign({"sub": user["id"], "tv": user["token_version"], "how": how}, "quantumguard-mfa", datetime.timedelta(minutes=5))
        return {"mfa_required": True, "mfa_token": ticket}
    audit(request, "auth.login", user, target=how)
    return api._session(request, user, how)


def _check_code(user_id: str, code: str) -> None:
    """Accept an authenticator or recovery code once. Five wrong answers lock the step for 15 minutes."""
    code = code.replace(" ", "")
    with db_cursor() as cur:
        cur.execute("SELECT *, mfa_locked_until > NOW() AS locked FROM users WHERE id = %s FOR UPDATE", (user_id,))
        user = cur.fetchone()
        if user["locked"]:
            raise HTTPException(status_code=429, detail="Too many wrong codes. Try again in 15 minutes.")
        step = totp.matching_step(totp.unseal(user["totp_secret"]), code, user["totp_last_step"]) if code.isdigit() else None
        digest = totp.recovery_hash(code)
        if step is not None:
            cur.execute("UPDATE users SET totp_last_step = %s, mfa_failures = 0 WHERE id = %s", (step, user_id))
            return
        if digest in user["recovery_hashes"]:
            cur.execute("UPDATE users SET recovery_hashes = array_remove(recovery_hashes, %s), mfa_failures = 0 WHERE id = %s", (digest, user_id))
            left = len(user["recovery_hashes"]) - 1
            _tell(user, "A recovery code was used", f"Someone signed in with one of your recovery codes. {left} left. {NOT_YOU}")
            return
        cur.execute("""UPDATE users SET mfa_failures = CASE WHEN mfa_failures >= 4 THEN 0 ELSE mfa_failures + 1 END,
                              mfa_locked_until = CASE WHEN mfa_failures >= 4 THEN NOW() + INTERVAL '15 minutes' END WHERE id = %s""", (user_id,))
    raise HTTPException(status_code=401, detail="That code is not right. Codes change every 30 seconds.")


@app.post("/auth/mfa/login", tags=["Auth"])
@limiter.limit("30/hour")
def mfa_login(request: Request, body: MfaLoginBody):
    need_db()
    try:
        claims = tokens.read(body.mfa_token, "quantumguard-mfa", ("tv", "how"))
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="This sign-in took too long. Enter your password again.")
    user = api.db_get_user_by_id(claims["sub"])
    if not user or not user.get("totp_enabled_at") or user["token_version"] != claims["tv"]:
        raise HTTPException(status_code=401, detail="This sign-in took too long. Enter your password again.")
    try:
        _check_code(user["id"], body.code)
    except HTTPException:
        audit(request, "auth.mfa", user, outcome="denied")
        raise
    audit(request, "auth.login", user, target="two-step")
    return api._session(request, user, claims["how"])


def _confirm_password(request: Request, user: dict, password: str) -> None:
    sessions.refuse_guessing(user["email"], request)
    if user.get("password_set") and not api.verify_password(password, password_hash(user)):
        sessions.count_failure(user["email"], request)
        audit(request, "auth.password_check", user, outcome="denied")
        raise HTTPException(status_code=403, detail="That password is not right.")


def prove(request: Request, user: dict, password: str, has_code: bool = False) -> None:
    """For steps that would lock the owner out: always the password, where there is one. Otherwise, or if two-step
    sign-in is on and no code comes with the request, a full sign-in from the last ten minutes."""
    if user.get("password_set"):
        _confirm_password(request, user, password)
    if not has_code and (user.get("totp_enabled_at") or not user.get("password_set")):
        sessions.need_fresh(user)


@app.post("/auth/mfa/setup", tags=["Auth"])
@limiter.limit("10/hour")
def mfa_setup(request: Request, body: PasswordBody, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user), prove(request, user, body.password)
    if user.get("totp_enabled_at"):
        raise HTTPException(status_code=409, detail="Two-step sign-in is already on.")
    secret = totp.new_secret()
    with db_cursor() as cur:
        cur.execute("UPDATE users SET totp_secret = %s, totp_last_step = 0 WHERE id = %s", (totp.seal(secret), user["id"]))
    return {"secret": secret, "uri": totp.uri(secret, user["email"])}


@app.post("/auth/mfa/enable", tags=["Auth"])
@limiter.limit("20/hour")
def mfa_enable(request: Request, body: CodeBody, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user)          # only someone who passed the setup knows the secret
    if user.get("totp_enabled_at") or not user.get("totp_secret"):
        raise HTTPException(status_code=409, detail="Start the setup again.")
    _check_code(user["id"], body.code)
    codes, hashes = totp.new_recovery_codes()
    with db_cursor() as cur:
        cur.execute("""UPDATE users SET totp_enabled_at = NOW(), recovery_hashes = %s, token_version = token_version + 1,
                              mfa_password_hash = hashed_password, hashed_password = %s
                       WHERE id = %s AND totp_enabled_at IS NULL RETURNING *""", (hashes, LOCKED_HASH, user["id"]))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=409, detail="Two-step sign-in is already on.")
        how, user = user["session"]["how"], dict(row)
    sessions.end(user["id"])
    audit(request, "auth.mfa_on", user)
    _tell(user, "Two-step sign-in is on", "From now on we ask for a code when you sign in. Keep your recovery codes somewhere safe.", request)
    return {"recovery_codes": codes, "session": api._session(request, user, how)}


@app.post("/auth/mfa/disable", tags=["Auth"])
@limiter.limit("10/hour")
def mfa_disable(request: Request, body: MfaOffBody, user: dict = Depends(get_current_user)):
    """Needs the password, if there is one, and a code. Ends every other session."""
    need_db(), not_demo(user)
    if not user.get("totp_enabled_at"):
        raise HTTPException(status_code=409, detail="Two-step sign-in is already off.")
    prove(request, user, body.password, has_code=bool(user.get("password_set")))
    _check_code(user["id"], body.code)
    with db_cursor() as cur:
        drop_two_step(cur, user["id"])
    sessions.end(user["id"], keep=user["session"]["id"])
    audit(request, "auth.mfa_off", user)
    _tell(user, "Two-step sign-in was turned off", NOT_YOU, request)
    return {"message": "Two-step sign-in is off. Other devices are signed out."}


# ── Profile and leaving ──────────────────────────────────────

@app.patch("/auth/profile", tags=["Auth"])
@limiter.limit("30/hour")
def update_profile(request: Request, body: ProfileBody, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user)
    with db_cursor() as cur:
        cur.execute("UPDATE users SET name = COALESCE(%s, name), email_alerts = COALESCE(%s, email_alerts) WHERE id = %s",
                    (body.name.strip() if body.name else None, body.email_alerts, user["id"]))
    return {"message": "Saved."}


@app.post("/auth/import-history", tags=["Auth"])
@limiter.limit("5/hour")
def import_history(request: Request, body: HistoryBody, user: dict = Depends(get_current_user)):
    """Bring over scores that Google sign-ins used to keep in Firestore. Works once, and only into your own list."""
    need_db(), not_demo(user)
    with db_cursor() as cur:
        cur.execute("SELECT id FROM users WHERE id = %s FOR UPDATE", (user["id"],))
        cur.execute("SELECT 1 FROM scan_history WHERE user_id = %s AND scan_type = 'imported' LIMIT 1", (user["id"],))
        if cur.fetchone():
            return {"imported": 0}
        for scan in body.scans:
            cur.execute("""INSERT INTO scan_history (id, user_id, user_email, target, score, findings, scan_type, target_key, created_at)
                           VALUES (%s, %s, %s, %s, %s, %s, 'imported', %s, LEAST(%s, NOW()))""",
                        (str(uuid.uuid4()), user["id"], user["email"], scan.target, scan.score, scan.findings, f"imported:{scan.target.lower()}", scan.created_at))
    return {"imported": len(body.scans)}


@app.get("/auth/export", tags=["Auth"])
@limiter.limit("5/hour")
def export_my_data(request: Request, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user), sessions.need_fresh(user)
    with db_cursor() as cur:
        cur.execute("SELECT id, email, name, plan, created_at, email_verified_at, email_alerts FROM users WHERE id = %s", (user["id"],))
        profile = dict(cur.fetchone())
        cur.execute("SELECT target, scan_type, score, findings, created_at, report FROM scan_history WHERE user_id = %s AND org_id IS NULL ORDER BY created_at", (user["id"],))
        scans = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT at, action, outcome, ip FROM audit_log WHERE actor_id = %s ORDER BY id DESC LIMIT 5000", (user["id"],))
        events = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT how, created_at, last_seen_at, ended_at, ip, device FROM sessions WHERE user_id = %s ORDER BY created_at", (user["id"],))
        signins = [dict(r) for r in cur.fetchall()]
        cur.execute("""SELECT t.subject, t.category, t.status, t.created_at, m.body, m.from_staff, m.created_at AS sent_at FROM support_tickets t JOIN support_messages m ON m.ticket_id = t.id
                       WHERE t.user_id = %s ORDER BY t.created_at, m.created_at""", (user["id"],))
        support = [dict(r) for r in cur.fetchall()]
    audit(request, "auth.export", user)
    return {"profile": profile, "scans": scans, "security_events": events, "sessions": signins, "support": support}


@app.post("/auth/delete-account", tags=["Auth"])
@limiter.limit("5/hour")
def delete_account(request: Request, body: DeleteBody, user: dict = Depends(get_current_user)):
    """Delete the account, its private scans, and any organization where it is the only member.
    Scans it made for an organization that goes on stay there, without its name."""
    need_db(), not_demo(user), prove(request, user, body.password)
    if body.confirm.lower().strip() != user["email"]:
        raise HTTPException(status_code=400, detail="Type your e-mail address exactly to confirm.")
    if user.get("plan") == "pro":
        raise HTTPException(status_code=409, detail="Cancel your paid plan first, so you are not charged again.")
    with db_cursor() as cur:
        cur.execute("SELECT 1 FROM organizations WHERE owner_id = %s AND subscription_status IN ('active', 'trialing', 'past_due') AND NOT cancel_at_period_end", (user["id"],))
        if cur.fetchone():
            raise HTTPException(status_code=409, detail="Cancel your organization's paid plan first, so you are not charged again.")
        cur.execute("""SELECT o.id FROM organizations o JOIN org_members m ON m.org_id = o.id AND m.user_id <> %s
                       WHERE o.owner_id = %s LIMIT 1""", (user["id"], user["id"]))
        if cur.fetchone():
            raise HTTPException(status_code=409, detail="Your organization has other members. Remove them or transfer it first.")
        cur.execute("DELETE FROM scan_history WHERE org_id IN (SELECT id FROM organizations WHERE owner_id = %s)", (user["id"],))
        cur.execute("UPDATE scan_history SET user_id = NULL, user_email = 'former member' WHERE user_id = %s AND org_id IS NOT NULL", (user["id"],))
        cur.execute("UPDATE api_keys SET revoked_at = NOW() WHERE created_by = %s AND revoked_at IS NULL", (user["id"],))
        cur.execute("DELETE FROM users WHERE id = %s", (user["id"],))
    request.state.session_cookie = ""
    audit(request, "auth.delete_account", user)
    return {"message": "Your account is deleted."}


from services import sso  # noqa: E402  (last: it uses the functions above)
