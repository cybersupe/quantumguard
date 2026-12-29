"""Company single sign-on with OpenID Connect: Microsoft Entra ID, Okta, Google Workspace and others.

An organization connects its own sign-in server and proves its e-mail domains with a DNS record. Only addresses under a
proven domain are accepted from that server. Someone who already has an account proves once, by signing in the usual way,
that it is theirs, so a company cannot open a person's existing account by itself.

The code flow with PKCE is used. The state is kept here, works once, and is tied to the browser that started."""

import base64
import datetime
import hashlib
import hmac
import logging
import re
import secrets
import time
import uuid
from urllib.parse import quote, urlencode, urlsplit

import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

import api
from api import app, audit, get_current_user, limiter, require, system_cursor as db_cursor      # sign-in is above tenants
from core import brand, fetch, sessions, tokens, totp
from core.netguard import BlockedTarget, normalize_domain
from core.rbac import Perm
from services import accounts
from services.accounts import need_db, need_verified, not_demo
from services.assets import _dns_txt

logger = logging.getLogger("quantumguard")
ALGORITHMS = ["RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"]
PREFIX = "" if sessions.LOCAL else "__Host-"
BROWSER, LINK = f"{PREFIX}qg_sso", f"{PREFIX}qg_sso_link"
MINUTES = 10
_cache: dict[str, tuple[float, dict]] = {}


class Connection(BaseModel):
    issuer: str = Field(min_length=8, max_length=300)
    client_id: str = Field(min_length=1, max_length=300)
    client_secret: str = Field("", max_length=1000)
    default_role: str = Field("viewer", pattern="^(viewer|member|auditor)$")

class Switches(BaseModel):
    enabled: bool | None = None
    required: bool | None = None

class Domain(BaseModel):
    domain: str = Field(min_length=3, max_length=253)

class Start(BaseModel):
    email: str = Field(max_length=254)
    next: str = Field("", max_length=300)
    again: bool = False                 # prove again who is there, before a sensitive step


class Refused(Exception):
    """Shown to the person as a short code. Details go to the log only."""


# ── The company's sign-in server ─────────────────────────────

def _get(url: str) -> dict:
    until, value = _cache.get(url, (0.0, {}))
    if until < time.monotonic():
        value = fetch.ask_json(url)
        if len(_cache) > 200:
            _cache.clear()
        _cache[url] = (time.monotonic() + 600, value)
    return value


def discover(issuer: str) -> dict:
    found = _get(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if str(found.get("issuer", "")).rstrip("/") != issuer.rstrip("/"):
        raise fetch.FetchError("another issuer")
    if not all(isinstance(found.get(k), str) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri")):
        raise fetch.FetchError("incomplete")
    page = urlsplit(found["authorization_endpoint"])
    if page.scheme != "https" and not (fetch.LOCAL and page.hostname == "127.0.0.1"):
        raise fetch.FetchError("sign-in page is not https")
    return found


def _claims(conf: dict, conn: dict, token: str, nonce: str) -> dict:
    try:
        head = jwt.get_unverified_header(token)
        if head.get("alg") not in ALGORITHMS:
            raise jwt.InvalidTokenError("algorithm")
        for fresh in (False, True):             # the server may have changed its keys since we looked
            if fresh:
                _cache.pop(conf["jwks_uri"], None)
            keys = [k for k in _get(conf["jwks_uri"]).get("keys", []) if k.get("use", "sig") == "sig" and (not head.get("kid") or k.get("kid") == head["kid"])]
            if keys:
                break
        if len(keys) != 1:
            raise jwt.InvalidTokenError("unknown key")
        claims = jwt.decode(token, jwt.PyJWK(keys[0], algorithm=head["alg"]).key, algorithms=[head["alg"]], audience=conn["client_id"], issuer=conf["issuer"],
                            leeway=60, options={"require": ["exp", "iat", "sub", "aud", "iss"]})
    except (jwt.PyJWTError, KeyError, TypeError, ValueError) as exc:
        raise Refused("token") from exc
    if not hmac.compare_digest(str(claims.get("nonce", "")).encode(), nonce.encode()):
        raise Refused("token")
    if isinstance(claims["aud"], list) and len(claims["aud"]) > 1 and claims.get("azp") != conn["client_id"]:
        raise Refused("token")
    return claims


# ── Settings, for the owner ──────────────────────────────────

def _callback(request: Request) -> str:
    """Under the address this browser uses. During a move there are two, and both must be entered at the company."""
    here = f"{request.url.scheme}://{request.headers.get('host', '')}"
    mine = next((u for u in brand.API_URLS if u == here or u == here.replace("http://", "https://", 1)), brand.API_URLS[0])
    return f"{mine}/auth/sso/callback"


@app.get("/org/sso", tags=["Single sign-on"])
def read_sso(ctx: dict = Depends(require(Perm.SSO_MANAGE))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("SELECT issuer, client_id, client_secret IS NOT NULL AS has_secret, default_role, enabled, required, last_ok_at FROM sso_connections WHERE org_id = %s", (ctx["org"]["id"],))
        conn = cur.fetchone()
        cur.execute("SELECT id, domain, token, verified_at FROM sso_domains WHERE org_id = %s ORDER BY domain", (ctx["org"]["id"],))
        return {"connection": conn, "domains": [dict(r) for r in cur.fetchall()], "callbacks": [f"{u}/auth/sso/callback" for u in brand.API_URLS]}


@app.post("/org/sso", tags=["Single sign-on"])
@limiter.limit("20/hour")
def save_sso(request: Request, body: Connection, ctx: dict = Depends(require(Perm.SSO_MANAGE))):
    """A changed connection is switched off until it is tried again."""
    org, user = ctx["org"], ctx["user"]
    not_demo(user), need_verified(user), sessions.need_fresh(user)
    issuer = body.issuer.strip().rstrip("/").removesuffix("/.well-known/openid-configuration")
    try:
        _cache.clear()
        issuer = discover(issuer)["issuer"]
    except BlockedTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc) + ".")
    except fetch.FetchError as exc:
        raise HTTPException(status_code=400, detail=f"We could not read the sign-in settings at that address ({exc}). Copy the issuer address from your identity provider.")
    sealed = totp.seal(body.client_secret.strip()) if body.client_secret.strip() else None
    with db_cursor() as cur:
        cur.execute("SELECT issuer, client_secret FROM sso_connections WHERE org_id = %s FOR UPDATE", (org["id"],))
        old = cur.fetchone()
        if not sealed and not (old and old["client_secret"] and old["issuer"] == issuer):
            # Never send a secret that belongs to one server to another
            raise HTTPException(status_code=400, detail="Enter the client secret.")
        cur.execute("""INSERT INTO sso_connections (org_id, issuer, client_id, client_secret, default_role) VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT (org_id) DO UPDATE SET issuer = EXCLUDED.issuer, client_id = EXCLUDED.client_id, client_secret = COALESCE(EXCLUDED.client_secret, sso_connections.client_secret),
                           default_role = EXCLUDED.default_role, enabled = FALSE, required = FALSE, last_ok_at = NULL""", (org["id"], issuer, body.client_id.strip(), sealed, body.default_role))
    audit(request, "org.sso_save", user, org["id"], f"issuer:{issuer}")
    return {"message": "Saved. Turn it on, then try it in a private window."}


@app.patch("/org/sso", tags=["Single sign-on"])
@limiter.limit("30/hour")
def switch_sso(request: Request, body: Switches, ctx: dict = Depends(require(Perm.SSO_MANAGE))):
    org, user = ctx["org"], ctx["user"]
    not_demo(user), sessions.need_fresh(user)
    with db_cursor() as cur:
        cur.execute("SELECT * FROM sso_connections WHERE org_id = %s FOR UPDATE", (org["id"],))
        conn = cur.fetchone()
        if not conn:
            raise HTTPException(status_code=409, detail="Save the connection first.")
        cur.execute("SELECT 1 FROM sso_domains WHERE org_id = %s AND verified_at IS NOT NULL", (org["id"],))
        if body.enabled and not cur.fetchone():
            raise HTTPException(status_code=409, detail="Prove at least one e-mail domain first.")
        enabled = conn["enabled"] if body.enabled is None else body.enabled
        required = enabled and (conn["required"] if body.required is None else body.required)
        if required and not conn["last_ok_at"]:
            raise HTTPException(status_code=409, detail="Someone must sign in this way first. Otherwise a mistake could lock everyone out.")
        cur.execute("UPDATE sso_connections SET enabled = %s, required = %s WHERE org_id = %s", (enabled, required, org["id"]))
        if required and not conn["required"]:
            cur.execute("""UPDATE sessions s SET ended_at = NOW() FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = %s AND s.user_id = m.user_id AND s.how <> 'sso' AND s.ended_at IS NULL
                           AND m.user_id <> %s AND split_part(u.email, '@', 2) IN (SELECT domain FROM sso_domains WHERE org_id = %s AND verified_at IS NOT NULL)""", (org["id"], org["owner_id"], org["id"]))
    audit(request, "org.sso_switch", user, org["id"], f"enabled:{enabled} required:{required}")
    return {"message": "Saved."}


@app.delete("/org/sso", tags=["Single sign-on"])
@limiter.limit("10/hour")
def remove_sso(request: Request, ctx: dict = Depends(require(Perm.SSO_MANAGE))):
    not_demo(ctx["user"]), sessions.need_fresh(ctx["user"])
    with db_cursor() as cur:
        cur.execute("DELETE FROM sso_connections WHERE org_id = %s", (ctx["org"]["id"],))
        cur.execute("DELETE FROM identities WHERE provider = 'sso' AND subject LIKE %s", (ctx["org"]["id"] + "|%",))
    audit(request, "org.sso_remove", ctx["user"], ctx["org"]["id"])
    return {"message": "Company sign-in is removed. People sign in with a password or Google. Those without a password can set one with \"Forgot your password?\"."}


@app.post("/org/sso/domains", tags=["Single sign-on"], status_code=201)
@limiter.limit("30/hour")
def add_domain(request: Request, body: Domain, ctx: dict = Depends(require(Perm.SSO_MANAGE))):
    not_demo(ctx["user"])
    try:
        domain = normalize_domain(body.domain.strip().lstrip("@"))
    except BlockedTarget as exc:
        raise HTTPException(status_code=400, detail=str(exc) + ".")
    with db_cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM sso_domains WHERE org_id = %s", (ctx["org"]["id"],))
        if cur.fetchone()["n"] >= 20:
            raise HTTPException(status_code=409, detail="You have reached the limit of 20 domains.")
        cur.execute("INSERT INTO sso_domains (id, org_id, domain, token) VALUES (%s, %s, %s, %s) ON CONFLICT (org_id, domain) DO NOTHING", (str(uuid.uuid4()), ctx["org"]["id"], domain, "qg-sso-" + secrets.token_hex(16)))
    return {"message": f"Now add the DNS record for {domain}."}


@app.post("/org/sso/domains/{domain_id}/verify", tags=["Single sign-on"])
@limiter.limit("30/hour")
def verify_domain(request: Request, domain_id: str, ctx: dict = Depends(require(Perm.SSO_MANAGE))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("SELECT * FROM sso_domains WHERE id = %s AND org_id = %s", (domain_id, ctx["org"]["id"]))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Domain not found.")
    if not any(hmac.compare_digest(v.strip().encode(), row["token"].encode()) for v in _dns_txt(f"_quantumguard-sso.{row['domain']}")):
        raise HTTPException(status_code=409, detail=f"We did not find the TXT record at _quantumguard-sso.{row['domain']} yet. DNS changes can take up to an hour.")
    try:
        with db_cursor() as cur:
            cur.execute("UPDATE sso_domains SET verified_at = COALESCE(verified_at, NOW()) WHERE id = %s", (domain_id,))
    except api.psycopg2.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="Another organization already uses this domain. Write to us if that is wrong.")
    audit(request, "org.sso_domain", ctx["user"], ctx["org"]["id"], f"domain:{row['domain']}")
    return {"message": f"{row['domain']} is proven."}


@app.delete("/org/sso/domains/{domain_id}", tags=["Single sign-on"])
@limiter.limit("30/hour")
def remove_domain(request: Request, domain_id: str, ctx: dict = Depends(require(Perm.SSO_MANAGE))):
    not_demo(ctx["user"]), sessions.need_fresh(ctx["user"])
    with db_cursor() as cur:
        cur.execute("DELETE FROM sso_domains WHERE id = %s AND org_id = %s", (domain_id, ctx["org"]["id"]))
        cur.execute("UPDATE sso_connections SET enabled = FALSE, required = FALSE WHERE org_id = %(o)s AND NOT EXISTS (SELECT 1 FROM sso_domains WHERE org_id = %(o)s AND verified_at IS NOT NULL)", {"o": ctx["org"]["id"]})
    audit(request, "org.sso_domain_remove", ctx["user"], ctx["org"]["id"])
    return {"message": "Domain removed."}


# ── Signing in ───────────────────────────────────────────────

def _connection_for(email: str) -> dict | None:
    with db_cursor() as cur:
        cur.execute("SELECT c.* FROM sso_connections c JOIN sso_domains d ON d.org_id = c.org_id AND d.verified_at IS NOT NULL WHERE d.domain = %s AND c.enabled", (email.rpartition("@")[2].lower().strip(),))
        return cur.fetchone()


def refuse_other_ways(request: Request, user: dict) -> None:
    """Where the company insists on its own sign-in, a password or Google is not enough. The owner is the way back in if
    the company's server fails. Someone who links an existing account still has to sign in the old way once."""
    conn = _connection_for(user["email"]) if api.db_pool is not None else None
    if not conn or not conn["required"]:
        return
    org = api.db_get_membership(user["id"]) if user.get("id") else None
    if org and (org["id"] != conn["org_id"] or org["role"] == "owner"):
        return
    ticket = _link_ticket(request)
    if ticket and ticket["sub"] == user.get("id"):
        return
    raise HTTPException(status_code=403, detail="Your company asks you to use its own sign-in. Choose \"Use company sign-in\".")


def _cookie(answer, name: str, value: str, same_site: str, seconds: int = MINUTES * 60) -> None:
    answer.set_cookie(name, value, max_age=seconds, path="/", httponly=True, samesite=same_site, secure=not sessions.LOCAL)


@app.post("/auth/sso/start", tags=["Single sign-on"])
@limiter.limit("60/hour")
def start(request: Request, body: Start):
    need_db()
    conn = _connection_for(body.email)
    if not conn:
        raise HTTPException(status_code=404, detail="No company sign-in is set up for this address. Use your password or Google.")
    try:
        conf = discover(conn["issuer"])
    except (fetch.FetchError, BlockedTarget) as exc:
        logger.warning("sso discovery failed: %s", exc)
        raise HTTPException(status_code=502, detail="Your company's sign-in server does not answer. Please try again shortly.")
    state, nonce, verifier, browser = (secrets.token_urlsafe(32) for _ in range(4))
    redirect_uri = _callback(request)
    goal = body.next if re.match(r"^/app(/|\?|$)", body.next) else "/app"
    with db_cursor() as cur:
        cur.execute("DELETE FROM sso_logins WHERE expires_at < NOW()")
        cur.execute("""INSERT INTO sso_logins (state_hash, browser_hash, org_id, nonce, verifier, redirect_uri, site, goal, again, expires_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW() + make_interval(mins => %s))""",
                    (_hash(state), _hash(browser), conn["org_id"], nonce, totp.seal(verifier), redirect_uri, brand.site_for(request), goal, body.again, MINUTES))
    ask = {"response_type": "code", "client_id": conn["client_id"], "redirect_uri": redirect_uri, "scope": "openid email profile", "state": state, "nonce": nonce, "login_hint": body.email,
           "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode(), "code_challenge_method": "S256"}
    if body.again:
        ask.update(prompt="login", max_age="0")
    page = conf["authorization_endpoint"]
    answer = JSONResponse({"url": f"{page}{'&' if '?' in page else '?'}{urlencode(ask)}"})
    _cookie(answer, BROWSER, browser, "lax")            # "lax", because the answer comes from the company's site
    return answer


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


@app.get("/auth/sso/callback", tags=["Single sign-on"], include_in_schema=False)
@limiter.limit("120/hour")
def callback(request: Request, state: str = "", code: str = "", error: str = ""):
    need_db()
    with db_cursor() as cur:
        cur.execute("DELETE FROM sso_logins WHERE state_hash = %s AND expires_at > NOW() RETURNING *", (_hash(state),))
        trip = cur.fetchone()
    if not trip or not hmac.compare_digest(trip["browser_hash"], _hash(request.cookies.get(BROWSER, ""))):
        return _home(brand.SITE, "failed", why="expired")
    site = trip["site"] if trip["site"] in brand.SITES or trip["site"] == brand.SITE else brand.SITE
    try:
        return _arrive(request, trip, site, code, error)
    except Refused as exc:
        logger.warning("sso refused: %s", exc)
        audit(request, "auth.sso", None, trip["org_id"], f"reason:{exc}", "denied")
        return _home(site, "failed", why=str(exc))


def _home(site: str, result: str, **more) -> RedirectResponse:
    answer = RedirectResponse(f"{site}/sign-in?{urlencode({'sso': result, **more})}", status_code=303)
    answer.delete_cookie(BROWSER, path="/", httponly=True, samesite="lax", secure=not sessions.LOCAL)
    return answer


def _arrive(request: Request, trip: dict, site: str, code: str, error: str) -> RedirectResponse:
    with db_cursor() as cur:
        cur.execute("SELECT * FROM sso_connections WHERE org_id = %s AND enabled", (trip["org_id"],))
        conn = cur.fetchone()
        cur.execute("SELECT domain FROM sso_domains WHERE org_id = %s AND verified_at IS NOT NULL", (trip["org_id"],))
        domains = {r["domain"] for r in cur.fetchall()}
    if error or not code or not conn:
        raise Refused("cancelled" if error in ("access_denied", "login_required") else "server")
    try:
        conf = discover(conn["issuer"])
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": trip["redirect_uri"], "code_verifier": totp.unseal(trip["verifier"])}
        secret, headers = totp.unseal(conn["client_secret"]), {}
        if "client_secret_post" in (conf.get("token_endpoint_auth_methods_supported") or []):
            form.update(client_id=conn["client_id"], client_secret=secret)
        else:                           # the standard's default
            headers["Authorization"] = "Basic " + base64.b64encode(f"{quote(conn['client_id'], safe='')}:{quote(secret, safe='')}".encode()).decode()
        token = fetch.ask_json(conf["token_endpoint"], form, headers).get("id_token")
        claims = _claims(conf, conn, str(token or ""), trip["nonce"])
    except (fetch.FetchError, BlockedTarget) as exc:
        logger.warning("sso exchange failed: %s", exc)
        raise Refused("server") from exc
    if trip["again"] and not time.time() - float(claims.get("auth_time") or 0) < 300:
        raise Refused("again")
    # Entra ID leaves out "email" for some accounts and then names the person in preferred_username
    email = str(claims.get("email") or claims.get("preferred_username") or "").lower().strip()
    if not re.match(api._EMAIL, email) or claims.get("email_verified") in (False, "false") or email.rpartition("@")[2] not in domains:
        raise Refused("address")

    subject = f"{conn['org_id']}|{conf['issuer']}|{claims['sub']}"
    with db_cursor() as cur:
        cur.execute("SELECT user_id FROM identities WHERE provider = 'sso' AND subject = %s", (subject,))
        known = cur.fetchone()
    user = api.db_get_user_by_id(known["user_id"]) if known else api.db_get_user(email)
    if user is None:
        user = _new_member(request, conn, email, str(claims.get("name") or email.split("@")[0])[:100], subject)
    else:
        org = api.db_get_membership(user["id"])
        if user.get("is_demo") or not org or org["id"] != conn["org_id"]:
            raise Refused("invite")             # has an account, but nobody let it into this organization, or it was removed
        if not known:
            answer = _home(site, "link", next=trip["goal"])
            _cookie(answer, LINK, tokens.sign({"sub": user["id"], "sso": subject}, "quantumguard-sso-link", datetime.timedelta(minutes=MINUTES)), "strict")
            return answer
    with db_cursor() as cur:
        cur.execute("UPDATE sso_connections SET last_ok_at = NOW() WHERE org_id = %s", (conn["org_id"],))
    audit(request, "auth.login", user, conn["org_id"], "sso")
    api._session(_as_web(request), user, "sso")
    # The company may have let the person through on an old sign-in. Sensitive steps here count from the real one,
    # and ask again if the company does not say when that was.
    with db_cursor() as cur:
        cur.execute("""UPDATE sessions SET auth_at = LEAST(NOW(), to_timestamp(%s)) WHERE id = (SELECT id FROM sessions WHERE user_id = %s AND how = 'sso' ORDER BY created_at DESC LIMIT 1)""",
                    (float(claims.get("auth_time") or 0), user["id"]))
    return _home(site, "done", next=trip["goal"])


def _as_web(request: Request) -> Request:
    """The browser comes straight from the company's page, without our header, and must still get the cookie."""
    request.scope["headers"] = [*request.scope["headers"], (b"x-qg-client", b"web")]
    return Request(request.scope)


def _new_member(request: Request, conn: dict, email: str, name: str, subject: str) -> dict:
    user = {"id": str(uuid.uuid4()), "email": email, "name": name, "hashed_password": api.hash_password(secrets.token_urlsafe(32)), "plan": "free", "scan_count": 0,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    try:
        api.db_create_user(user)
    except api.psycopg2.errors.UniqueViolation:
        raise Refused("expired")
    with db_cursor() as cur:
        cur.execute("UPDATE users SET password_set = FALSE, email_verified_at = NOW() WHERE id = %s", (user["id"],))
        cur.execute("INSERT INTO identities (provider, subject, user_id) VALUES ('sso', %s, %s)", (subject, user["id"]))
        cur.execute("INSERT INTO org_members (id, org_id, user_id, user_email, role) VALUES (%s, %s, %s, %s, %s)", (str(uuid.uuid4()), conn["org_id"], user["id"], email, conn["default_role"]))
        cur.execute("UPDATE org_invitations SET status = 'cancelled' WHERE org_id = %s AND email = %s AND status = 'pending'", (conn["org_id"], email))
    audit(request, "org.member_add_sso", user, conn["org_id"], f"role:{conn['default_role']}")
    return api.db_get_user_by_id(user["id"])


def _link_ticket(request: Request) -> dict | None:
    try:
        return tokens.read(request.cookies.get(LINK, ""), "quantumguard-sso-link", ("sso",))
    except jwt.PyJWTError:
        return None


@app.post("/auth/sso/link", tags=["Single sign-on"])
@limiter.limit("20/hour")
def link(request: Request, user: dict = Depends(get_current_user)):
    """Second half of the first company sign-in to an account that already exists. The person has just signed in to it."""
    need_db(), not_demo(user), sessions.need_fresh(user)
    ticket = _link_ticket(request)
    if not ticket or ticket["sub"] != user["id"]:
        raise HTTPException(status_code=409, detail="This took too long, or you signed in to another account. Start the company sign-in again.")
    with db_cursor() as cur:
        cur.execute("DELETE FROM identities WHERE provider = 'sso' AND user_id = %s", (user["id"],))
        cur.execute("INSERT INTO identities (provider, subject, user_id) VALUES ('sso', %s, %s) ON CONFLICT DO NOTHING", (ticket["sso"], user["id"]))
        if not cur.rowcount:
            raise HTTPException(status_code=409, detail="That company account opens a different QuantumGuard account.")
        cur.execute("UPDATE sso_connections SET last_ok_at = NOW() WHERE org_id = %s", (ticket["sso"].split("|")[0],))
    audit(request, "auth.sso_linked", user, ticket["sso"].split("|")[0])
    accounts._tell(user, "Company sign-in was added to your account", f"You can now sign in through your company. {accounts.NOT_YOU}", request)
    answer = JSONResponse({"message": "Linked. From now on, company sign-in opens this account."})
    answer.delete_cookie(LINK, path="/", httponly=True, samesite="strict", secure=not sessions.LOCAL)
    return answer
