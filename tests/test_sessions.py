"""QG-08: sessions, Google linking, asking again before sensitive steps, two-step sign-in and key rotation."""

import importlib.util
import uuid
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

import api
from core import sessions, tokens, totp
from tests.conftest import needs_db

pytestmark = needs_db
WEB = {"X-QG-Client": "web", "Origin": "https://quantumguard.site"}


def sql(text, *args):
    with api.db_cursor() as cur:
        cur.execute(text, args)
        return cur.fetchall() if cur.description else None


def age(person, column, minutes):
    sql(f"UPDATE sessions SET {column} = {column} - make_interval(mins => %s) WHERE user_id = %s", minutes, person.id)


def two_step(person):
    secret = person.call("POST", "/auth/mfa/setup", json={"password": person.password}).json()["secret"]
    r = person.call("POST", "/auth/mfa/enable", json={"code": code(secret, -1)}).json()
    person.token = r["session"]["access_token"]
    person.recovery = r["recovery_codes"]
    return secret


def code(secret, shift=0):
    import time
    return totp.code_at(secret, int(time.time()) // 30 + shift)


@pytest.fixture
def browser(person):
    """A person signed in the way our site does it."""
    def make(**kwargs):
        who = person(**kwargs)
        web = TestClient(api.app)
        web.last = web.post("/auth/login", json={"email": who.email, "password": who.password}, headers=WEB)
        assert web.last.status_code == 200
        return who, web
    return make


# ── The browser never holds a readable token ─────────────────

def test_browser_gets_a_cookie_and_no_token(browser):
    _, web = browser()
    cookie = web.last.headers["set-cookie"]
    assert "access_token" not in web.last.text and "HttpOnly" in cookie and "SameSite=Strict" in cookie and "Domain" not in cookie
    assert web.get("/auth/me", headers=WEB).status_code == 200


def test_cookie_is_secure_and_host_bound_outside_development(monkeypatch):
    monkeypatch.setattr(sessions, "LOCAL", False)
    assert api._cookie("x").endswith("; Secure") and "Path=/" in api._cookie("x")
    source = Path(sessions.__file__).read_text()
    assert '"__Host-qg_session"' in source and 'in ("development", "test")' in source


@pytest.mark.parametrize("headers", [{}, {"Origin": "https://evil.example"}, {"X-QG-Client": "web", "Origin": "https://evil.example"}, {"X-QG-Client": "web", "Origin": "null"}])
def test_another_site_cannot_use_the_cookie(browser, headers):
    who, web = browser()
    assert web.post("/auth/logout-all", headers=headers).status_code == 401
    assert who.call("GET", "/auth/me").status_code == 200


def test_only_our_origins_may_send_cookies(client):
    ask = lambda origin: client.options("/auth/me", headers={"Origin": origin, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "x-qg-client"})
    good, bad = ask("https://quantumguard.site"), ask("https://evil.example")
    assert good.headers["access-control-allow-origin"] == "https://quantumguard.site" and good.headers["access-control-allow-credentials"] == "true"
    assert bad.status_code == 400 and "access-control-allow-origin" not in bad.headers


def test_the_site_stores_no_token():
    source = "".join(p.read_text() for p in (Path(__file__).parent.parent / "dashboard/src").rglob("*.js*"))
    assert "access_token" not in source and "Authorization" not in source.replace('"Authorization"', "")


# ── Sessions end ─────────────────────────────────────────────

def test_idle_session_ends(person):
    p = person()
    age(p, "last_seen_at", 59)
    assert p.call("GET", "/auth/me").status_code == 200        # and this use keeps it alive
    age(p, "last_seen_at", 59)
    assert p.call("GET", "/auth/me").status_code == 200
    age(p, "last_seen_at", 61)
    assert p.call("GET", "/auth/me").status_code == 401


def test_no_session_outlives_a_day_however_much_it_is_used(client, person):
    p = person()
    age(p, "expires_at", 24 * 60 - 1)
    assert p.call("GET", "/auth/me").status_code == 200
    age(p, "expires_at", 1)
    assert p.call("GET", "/auth/me").status_code == 401
    assert client.post("/auth/refresh", headers=p.headers).status_code == 404        # nothing renews a session without signing in
    claims = jwt.decode(p.token, options={"verify_signature": False})
    assert claims["exp"] - claims["iat"] == 24 * 3600


def test_signing_out_ends_the_session_on_the_server(browser):
    _, web = browser()
    stolen = web.cookies.get(sessions.COOKIE)
    r = web.post("/auth/logout", headers=WEB)
    assert "Max-Age=0" in r.headers["set-cookie"]
    web.cookies.set(sessions.COOKIE, stolen)
    assert web.get("/auth/me", headers=WEB).status_code == 401


def test_devices_can_be_seen_and_signed_out(client, person):
    p, other = person(), person()
    phone = client.post("/auth/login", json={"email": p.email, "password": p.password}, headers={"User-Agent": "Phone"}).json()["access_token"]
    listed = p.call("GET", "/auth/sessions").json()["sessions"]
    assert len(listed) == 2 and [s["device"] for s in listed if not s["current"]] == ["Phone"]
    target = next(s["id"] for s in listed if not s["current"])
    assert other.call("DELETE", f"/auth/sessions/{target}").status_code == 404
    assert p.call("DELETE", f"/auth/sessions/{target}").status_code == 200
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {phone}"}).status_code == 401 and p.call("GET", "/auth/me").status_code == 200


# ── Google ───────────────────────────────────────────────────

def test_same_address_alone_does_not_open_a_password_account(client, person, google):
    owner = person()
    r = google(owner.email).json()
    assert r["link_required"] and "access_token" not in r
    link = lambda password: client.post("/auth/google/link", json={"link_token": r["link_token"], "password": password})
    assert link("wrong").status_code == 403
    assert link(owner.password).json()["user"]["id"] == owner.id
    assert google(owner.email).json()["user"]["id"] == owner.id            # from now on directly


def test_link_ticket_is_no_session_and_dies_with_a_password_change(client, person, google):
    owner = person()
    ticket = google(owner.email).json()["link_token"]
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {ticket}"}).status_code == 401
    owner.call("POST", "/auth/change-password", json={"current_password": owner.password, "new_password": "a different long one"})
    assert client.post("/auth/google/link", json={"link_token": ticket, "password": "a different long one"}).status_code == 401


def test_account_follows_the_google_account_not_the_address(google):
    first = google("moves@example.com" + uuid.uuid4().hex[:6], subject="A1" + uuid.uuid4().hex)
    email = first.json()["user"]["email"]
    assert google(email, subject="someone-new").status_code == 409           # the address now belongs to another Google account
    subject = "S" + uuid.uuid4().hex
    uid = google("old-" + email, subject=subject).json()["user"]["id"]
    assert google("new-" + email, subject=subject).json()["user"]["id"] == uid


@pytest.mark.parametrize("bad", [{"provider": "password"}, {"age": 3600}, {"token": "bad"}])
def test_other_providers_and_old_google_sign_ins_are_refused(google, bad):
    assert google(f"{uuid.uuid4().hex}@example.com", **bad).status_code == 401


def test_revoked_google_accounts_are_checked_when_we_can(google, monkeypatch):
    seen = []
    real = api.fb_auth.verify_id_token
    monkeypatch.setattr(api.fb_auth, "verify_id_token", staticmethod(lambda t, check_revoked=False: seen.append(check_revoked) or real(t)))
    google("a@b.example"), monkeypatch.setattr(api, "_firebase_ready", True), google("a@b.example")
    assert seen == [False, True]


def test_unlinking_google_needs_a_password_and_ends_other_sessions(client, person, google):
    email = f"{uuid.uuid4().hex}@example.com"
    token = lambda r: {"Authorization": f"Bearer {r.json()['access_token']}"}
    mine, elsewhere = token(google(email)), token(google(email))
    assert client.post("/auth/google/unlink", headers=mine).status_code == 409
    r = client.post("/auth/change-password", json={"new_password": "now with a password"}, headers=mine)
    mine, elsewhere = token(r), token(google(email))
    assert client.post("/auth/google/unlink", headers=mine).status_code == 200
    assert client.get("/auth/me", headers=elsewhere).status_code == 401
    assert client.get("/auth/me", headers=mine).json()["google_linked"] is False
    assert google(email).json()["link_required"]


def test_google_still_needs_the_second_step(client, person, google):
    p = person()
    two_step(p)
    r = client.post("/auth/google/link", json={"link_token": google(p.email).json()["link_token"], "password": p.password}).json()
    assert r["mfa_required"] and "access_token" not in r and google(p.email).json()["mfa_required"]


# ── Asking again ─────────────────────────────────────────────

SENSITIVE = [("owner", "POST", "/org/api-keys", {"name": "ci"}), ("owner", "POST", "/org/transfer", {"email": "{admin}"}), ("owner", "PATCH", "/org/member/{member}", {"role": "admin"}),
             ("owner", "POST", "/org/invite", {"email": "new@example.com", "role": "admin"}), ("owner", "GET", "/auth/export", None), ("owner", "POST", "/auth/google/unlink", None)]


@pytest.mark.parametrize("who,method,path,body", SENSITIVE)
def test_sensitive_steps_need_a_recent_sign_in(org, who, method, path, body):
    p = org[who]
    fill = lambda t: t.replace("{admin}", org["admin"].email).replace("{member}", org["member"].email)
    send = lambda: p.call(method, fill(path), json=body and {k: fill(v) for k, v in body.items()})
    age(p, "auth_at", 11)
    r = send()
    assert r.status_code == 403 and r.json()["reauth"] is True
    assert p.call("POST", "/auth/reauth", json={"password": "wrong"}).status_code == 403 and send().json().get("reauth")
    assert p.call("POST", "/auth/reauth", json={"password": p.password}).status_code == 200
    assert not send().json().get("reauth")


def test_ordinary_work_is_not_interrupted(org):
    age(org["owner"], "auth_at", 600)
    for path in ("/auth/me", "/org/me", "/scans", "/overview", "/org/api-keys"):
        assert org["owner"].call("GET", path).status_code == 200


def test_steps_that_lock_the_owner_out_always_need_the_password(person):
    p = person()
    for path, body in (("/auth/mfa/setup", {}), ("/auth/change-password", {"new_password": "another long one"}), ("/auth/delete-account", {"confirm": p.email})):
        assert p.call("POST", path, json=body).status_code == 403


def test_two_step_accounts_confirm_with_both(person):
    p = person()
    secret = two_step(p)
    age(p, "auth_at", 11)
    change = {"current_password": p.password, "new_password": "another long one"}
    assert p.call("POST", "/auth/change-password", json=change).json()["reauth"]
    assert p.call("POST", "/auth/reauth", json={"password": p.password}).status_code == 400
    assert p.call("POST", "/auth/reauth", json={"password": p.password, "code": code(secret)}).status_code == 200
    assert p.call("POST", "/auth/change-password", json=change).status_code == 200


def test_google_can_confirm_only_with_the_linked_account(client, google):
    email = f"{uuid.uuid4().hex}@example.com"
    head = {"Authorization": f"Bearer {google(email).json()['access_token']}"}
    call = lambda m, p, json: client.request(m, p, json=json, headers=head)
    assert google(email, path="/auth/reauth", subject="other", call=call).status_code == 403
    assert google(email, path="/auth/reauth", call=call).status_code == 200


# ── Two-step sign-in ─────────────────────────────────────────

def test_turning_two_step_off_needs_password_and_code_and_ends_other_sessions(client, person):
    p = person()
    secret = two_step(p)
    ticket = client.post("/auth/login", json={"email": p.email, "password": p.password}).json()["mfa_token"]
    other = client.post("/auth/mfa/login", json={"mfa_token": ticket, "code": p.recovery[0]}).json()["access_token"]
    assert p.call("POST", "/auth/mfa/disable", json={"code": code(secret)}).status_code == 403
    assert p.call("POST", "/auth/mfa/disable", json={"code": "000000", "password": p.password}).status_code == 401
    assert p.call("POST", "/auth/mfa/disable", json={"code": code(secret), "password": p.password}).status_code == 200
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {other}"}).status_code == 401 and p.call("GET", "/auth/me").json()["two_step"] is False


# ── Guessing ─────────────────────────────────────────────────

def test_guessing_one_password_from_many_addresses_is_stopped(client, person, monkeypatch):
    p, address = person(), ["203.0.113.1"]
    monkeypatch.setattr(sessions, "client_ip", lambda r: address[0])
    guess = lambda password="wrong": client.post("/auth/login", json={"email": p.email, "password": password}).status_code
    for i in range(10):
        address[0] = f"203.0.113.{i + 10}"
        assert guess() == 401
        api.limiter.reset()
    address[0] = "203.0.113.99"
    assert guess(p.password) == 429
    address[0] = sql("SELECT ip FROM sessions WHERE user_id = %s", p.id)[0]["ip"]        # where they signed in before
    assert guess(p.password) == 200


# ── Changing the signing key ─────────────────────────────────

def test_key_rotation_keeps_people_signed_in_and_two_step_working(client, person, monkeypatch):
    p = person()
    secret, old = two_step(p), next(iter(tokens.keys().values()))
    new = uuid.uuid4().hex * 2
    monkeypatch.setenv("JWT_SECRET_KEY", new), monkeypatch.setenv("JWT_SECRET_KEY_PREVIOUS", old)
    assert p.call("GET", "/auth/me").status_code == 200
    fresh = tokens.sign({"sub": "x"}, "a", sessions.WHOLE)
    assert jwt.get_unverified_header(fresh)["kid"] == tokens.key_id(new)

    spec = importlib.util.spec_from_file_location("rotate", Path(__file__).parent.parent / "ops/reseal_two_step.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.reseal_all(api.db_cursor) >= 1
    monkeypatch.delenv("JWT_SECRET_KEY_PREVIOUS")
    assert p.call("GET", "/auth/me").status_code == 401                         # the old key is worthless now
    assert totp.unseal(sql("SELECT totp_secret FROM users WHERE id = %s", p.id)[0]["totp_secret"]) == secret
    monkeypatch.setenv("JWT_SECRET_KEY", old), monkeypatch.setenv("JWT_SECRET_KEY_PREVIOUS", new)
    module.reseal_all(api.db_cursor)


def test_a_weak_previous_key_stops_the_start(monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY_PREVIOUS", "short")
    with pytest.raises(RuntimeError):
        tokens.keys()
