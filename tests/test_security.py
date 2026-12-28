"""Security regressions. The first tests reproduce exploits that worked on v2.8.0."""

import hashlib
import hmac
import io
import json
import os
import subprocess
import sys
import time
import types
import uuid
import zipfile

import jwt
import pytest

import api
from core import archive, netguard, ratelimit, tokens
from core.rbac import Perm, ROLE_PERMISSIONS, can


def make_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buffer.getvalue()


def upload(client, content, **kwargs):
    return client.post("/public-scan-zip", files={"file": ("code.zip", content)}, **kwargs)


# ── Server file read through /scan ───────────────────────────

def test_local_scan_is_off_by_default(client, tmp_path):
    r = client.post("/scan", headers={"x-api-key": "quantumguard-secret-2026"}, json={"directory": str(tmp_path)})
    assert r.status_code == 404


def test_local_scan_is_confined_to_its_root(client, tmp_path, monkeypatch):
    root, outside = tmp_path / "root", tmp_path / "root-secrets"
    (root / "app").mkdir(parents=True), outside.mkdir()
    (root / "app" / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (root / "link").symlink_to(outside)
    monkeypatch.setattr(api, "LOCAL_SCAN_ROOT", str(root)), monkeypatch.setattr(api, "API_KEY", "k" * 40)
    scan = lambda d, key="k" * 40: client.post("/scan", headers={"x-api-key": key}, json={"directory": d})
    assert scan("app").json()["findings"][0]["file"] == "a.py"
    assert scan("app", "wrong").status_code == 401
    for escape in ("..", "../root-secrets", str(outside), "/etc", "link"):
        assert scan(escape).status_code == 404, escape


@pytest.mark.parametrize("name,value", [("JWT_SECRET_KEY", ""), ("JWT_SECRET_KEY", "short"),
                                        ("API_KEY", "quantumguard-secret-2026")])
def test_startup_refuses_missing_weak_or_published_secrets(name, value):
    env = {**os.environ, "LOCAL_SCAN_ROOT": "/tmp", "API_KEY": "k" * 40, name: value}
    run = subprocess.run([sys.executable, "-c", "import api"], env=env, capture_output=True, text=True)
    assert run.returncode != 0 and f"{name} must be set" in run.stderr


# ── SSRF ─────────────────────────────────────────────────────

@pytest.mark.parametrize("address,public", [
    ("8.8.8.8", True), ("2606:4700::1111", True), ("127.0.0.1", False), ("10.1.2.3", False),
    ("169.254.169.254", False), ("100.64.0.1", False), ("0.0.0.0", False), ("::1", False), ("::", False),
    ("fe80::1", False), ("fd00::1", False), ("::ffff:127.0.0.1", False), ("64:ff9b::a9fe:a9fe", False),
    ("2002:7f00:1::", False), ("224.0.0.1", False),
])
def test_public_address_check(address, public):
    assert netguard.is_public_ip(address) is public


@pytest.mark.parametrize("domain", ["127.0.0.1", "localhost", "[::1]", "169.254.169.254", "0x7f.1", "2130706433",
                                    "user@example.com", "example.com:22", "a b.com", "", "metadata", "-x.com"])
def test_tls_rejects_non_domains_before_any_lookup(client, domain, monkeypatch):
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda *a, **k: pytest.fail("lookup attempted"))
    assert client.post("/analyze-tls", json={"domain": domain}).status_code == 400


def test_tls_rejects_names_with_any_private_address(client, monkeypatch):
    infos = [(2, 1, 6, "", ("93.184.216.34", 443)), (2, 1, 6, "", ("10.0.0.5", 443))]
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda *a, **k: infos)
    monkeypatch.setattr(netguard.socket, "create_connection", lambda *a, **k: pytest.fail("connected"))
    assert client.post("/analyze-tls", json={"domain": "rebind.example.com"}).status_code == 400


def test_connection_uses_the_checked_address(monkeypatch):
    used = []
    monkeypatch.setattr(netguard.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))])
    monkeypatch.setattr(netguard.socket, "create_connection", lambda addr, timeout: used.append(addr))
    netguard.connect_public("example.com", 443)
    assert used == [("93.184.216.34", 443)]


@pytest.mark.parametrize("url", ["https://evil.com/github.com/a/b", "http://github.com/a/b", "https://github.com/a",
                                 "https://github.com.evil.com/a/b", "https://github.com/a/..", "https://github.com/a/b?x=1",
                                 "https://github.com/a/b/../../c", "https://x@github.com/a/b"])
def test_github_url_must_be_exact(url):
    with pytest.raises(netguard.BlockedTarget):
        netguard.parse_github_url(url)


def test_github_url_accepts_normal_forms():
    for url in ("https://github.com/a/b.js", "https://github.com/a/b.js/", "https://www.github.com/a/b.js.git"):
        assert netguard.parse_github_url(url) == ("a", "b.js")


# ── Archives and uploads ─────────────────────────────────────

def test_zip_bomb_is_rejected_and_cleaned_up(client, monkeypatch, tmp_path):
    monkeypatch.setattr(archive, "MAX_TOTAL_BYTES", 5_000_000), monkeypatch.setattr(api.tempfile, "tempdir", str(tmp_path))
    r = upload(client, make_zip({"a.py": b"0" * 6_000_000}))
    assert r.status_code == 400 and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("name", ["../evil.py", "/etc/evil.py", "a/../../evil.py", "..\\evil.py", "C:/evil.py"])
def test_zip_traversal_is_rejected(client, name):
    assert upload(client, make_zip({name: "x"})).status_code == 400


def test_zip_symlinks_are_ignored(tmp_path):
    info = zipfile.ZipInfo("link"); info.external_attr = 0o120777 << 16
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr(info, "/etc/passwd")
    archive.safe_extract(zipfile.ZipFile(buffer), str(tmp_path))
    assert list(tmp_path.iterdir()) == []


def test_oversized_bodies_are_rejected(client):
    assert client.post("/auth/login", content=b"x" * 300_000).status_code == 413
    assert upload(client, b"x" * (11 * 1024 * 1024)).status_code == 413

    def chunks():
        yield from (b"x" * 100_000 for _ in range(5))
    assert client.post("/auth/login", content=chunks()).status_code in (400, 413)


# ── Information exposure ─────────────────────────────────────

def test_scan_output_hides_secrets_and_server_paths(client):
    code = 'SECRET_KEY = "prod-value-abcdef-0123456789"\nimport hashlib\nhashlib.md5(b"x")\n'
    r = upload(client, make_zip({"src/settings.py": code}))
    assert r.status_code == 200
    assert "prod-value" not in r.text and "/tmp/" not in r.text
    assert {f["file"] for f in r.json()["findings"]} == {"src/settings.py"}


def test_internal_errors_are_not_leaked(client, monkeypatch):
    def boom(*a, **k): raise RuntimeError("password=hunter2 at db.internal")
    monkeypatch.setattr(api, "scan_directory", boom)
    r = upload(client, make_zip({"a.py": "x"}))
    assert r.status_code == 500 and "hunter2" not in r.text and "Reference" in r.json()["detail"]


def test_security_headers_and_cors(client):
    r = client.get("/health", headers={"Origin": "https://evil.example"})
    assert r.headers["x-content-type-options"] == "nosniff" and "access-control-allow-origin" not in r.headers
    r = client.get("/health", headers={"Origin": "https://quantumguard.site"})
    assert r.headers["access-control-allow-origin"] == "https://quantumguard.site"


# ── Tokens ───────────────────────────────────────────────────

def test_forged_tokens_are_rejected(client, person):
    p = person()
    claims = jwt.decode(p.token, options={"verify_signature": False})
    me = lambda t: client.get("/auth/me", headers={"Authorization": f"Bearer {t}"}).status_code
    (kid, secret), = tokens.keys().items()
    sign = lambda c, key=secret, k=kid: jwt.encode(c, key, algorithm="HS256", headers={"kid": k})
    assert me(p.token) == 200
    assert me(sign(claims)) == 200
    assert me(sign(claims, "y" * 40)) == me(sign(claims, k="other")) == me(jwt.encode(claims, secret, algorithm="HS256")) == 401
    assert me(sign({**claims, "sid": "other"})) == 401
    assert me(jwt.encode(claims, None, algorithm="none")) == 401
    assert me(sign({**claims, "exp": 1})) == 401
    assert me(sign({**claims, "aud": "other"})) == 401
    assert me(sign({k: v for k, v in claims.items() if k != "tv"})) == 401


def test_logout_all_and_password_change_revoke_tokens(client, person):
    p = person(); old = p.headers
    assert p.call("POST", "/auth/logout-all").status_code == 200
    assert client.get("/auth/me", headers=old).status_code == 401
    p.token = client.post("/auth/login", json={"email": p.email, "password": p.password}).json()["access_token"]
    change = {"current_password": "wrong", "new_password": "another long one"}
    assert p.call("POST", "/auth/change-password", json=change).status_code == 403
    r = p.call("POST", "/auth/change-password", json={**change, "current_password": p.password})
    assert r.status_code == 200 and p.call("GET", "/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).status_code == 200


def test_login_is_rate_limited(client):
    codes = [client.post("/auth/login", json={"email": f"{uuid.uuid4().hex}@example.com", "password": "x"}).status_code for _ in range(21)]
    assert codes[:20] == [401] * 20 and codes[20] == 429


def test_forwarded_header_cannot_dodge_limits(client):
    codes = {client.post("/auth/login", json={"email": f"{uuid.uuid4().hex}@example.com", "password": "x"},
                         headers={"X-Forwarded-For": f"1.2.3.{i}"}).status_code for i in range(21)}
    assert 429 in codes


def test_client_ip_trusts_only_our_proxies(monkeypatch):
    request = types.SimpleNamespace(client=types.SimpleNamespace(host="10.0.0.1"),
                                    headers={"x-forwarded-for": "6.6.6.6, 203.0.113.9"})
    assert ratelimit.client_ip(request) == "10.0.0.1"
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", "1")
    assert ratelimit.client_ip(request) == "203.0.113.9"


def test_client_ip_on_render_comes_from_cloudflare(monkeypatch):
    request = types.SimpleNamespace(client=types.SimpleNamespace(host="6.6.6.6"),
                                    headers={"cf-connecting-ip": "203.0.113.9", "x-forwarded-for": "6.6.6.6"})
    assert ratelimit.client_ip(request) == "6.6.6.6"
    monkeypatch.setenv("RENDER", "true")
    assert ratelimit.client_ip(request) == "203.0.113.9"


def test_daily_quota_follows_the_plan(client, monkeypatch):
    monkeypatch.setitem(ratelimit.DAILY_SCANS, "anonymous", 2)
    z = make_zip({"a.py": "x = 1"})
    assert [upload(client, z).status_code for _ in range(3)] == [200, 200, 429]


# ── Billing ──────────────────────────────────────────────────

class FakeStripe:
    """Customer cus_victim holds a live subscription bought by user 'victim'."""
    def __init__(self, owner="victim"):
        sub = types.SimpleNamespace(status="active", current_period_end=1, metadata={"user_id": owner})
        self.api_key = "sk_test"
        self.Subscription = types.SimpleNamespace(list=lambda customer, **k: types.SimpleNamespace(
            data=[sub] if customer == "cus_victim" else []))
        session = types.SimpleNamespace(metadata={"user_id": owner}, customer="cus_victim")
        self.checkout = types.SimpleNamespace(Session=types.SimpleNamespace(retrieve=lambda i: session))
        self.billing_portal = types.SimpleNamespace(Session=types.SimpleNamespace(
            create=lambda customer, **k: types.SimpleNamespace(url=f"https://portal/{customer}")))


@pytest.mark.parametrize("route", ["refresh-plan", "customer-portal", "billing-info", "create-checkout-session"])
def test_billing_requires_sign_in(client, route):
    assert client.post(f"/{route}", json={"user_id": "victim", "user_email": "v@corp.com"}).status_code == 401


def test_billing_ignores_identity_in_the_body(client, person, monkeypatch):
    monkeypatch.setattr(api, "stripe", FakeStripe())
    attacker, body = person(), {"user_id": "victim", "user_email": "v@corp.com"}
    assert attacker.call("POST", "/refresh-plan", json=body).json()["plan"] == "free"
    assert attacker.call("POST", "/billing-info", json=body).json()["plan"] == "free"
    assert attacker.call("POST", "/customer-portal", json=body).status_code == 404
    assert attacker.call("POST", "/refresh-plan", json={"session_id": "cs_victim"}).status_code == 403
    # Even with the victim's customer id planted on the account, ownership is checked at Stripe
    monkeypatch.setattr(api, "_customer_id", lambda account: "cus_victim")
    assert attacker.call("POST", "/customer-portal", json={}).status_code == 404


def test_no_checkout_during_the_free_beta(client, person, monkeypatch):
    monkeypatch.setattr(api, "stripe", FakeStripe())
    assert person().call("POST", "/create-checkout-session", json={}).status_code == 403


def test_paying_customer_gets_pro(client, person, monkeypatch):
    buyer = person()
    monkeypatch.setattr(api, "stripe", FakeStripe(owner=buyer.id))
    if api.db_pool is None:
        monkeypatch.setattr(api, "_set_plan", lambda *a: True)
    assert buyer.call("POST", "/refresh-plan", json={"session_id": "cs_mine"}).json()["plan"] == "pro"
    monkeypatch.setattr(api, "_customer_id", lambda account: "cus_victim")
    assert buyer.call("POST", "/customer-portal", json={}).json()["url"].endswith("cus_victim")


def stripe_event(kind, obj, secret):
    payload = json.dumps({"id": "evt", "object": "event", "type": kind, "data": {"object": obj}})
    stamp = int(time.time())
    mac = hmac.new(secret.encode(), f"{stamp}.{payload}".encode(), hashlib.sha256).hexdigest()
    return {"content": payload, "headers": {"stripe-signature": f"t={stamp},v1={mac}"}}


def test_webhook_refuses_forgeries(client, monkeypatch):
    event = {"object": "checkout.session", "payment_status": "paid", "metadata": {"user_id": "attacker"}}
    monkeypatch.setattr(api, "_set_plan", lambda *a: pytest.fail("plan changed"))
    assert client.post("/stripe-webhook", **stripe_event("checkout.session.completed", event, "guess")).status_code == 400
    monkeypatch.setattr(api, "STRIPE_WEBHOOK_SECRET", "")
    assert client.post("/stripe-webhook", **stripe_event("checkout.session.completed", event, "")).status_code == 503


@pytest.mark.parametrize("kind,obj,plan", [
    ("checkout.session.completed", {"object": "checkout.session", "payment_status": "paid"}, "pro"),
    ("checkout.session.completed", {"object": "checkout.session", "payment_status": "unpaid"}, None),
    ("customer.subscription.updated", {"object": "subscription", "status": "unpaid"}, "free"),
    ("customer.subscription.updated", {"object": "subscription", "status": "active"}, "pro"),
    ("customer.subscription.deleted", {"object": "subscription", "status": "canceled"}, "free"),
])
def test_webhook_applies_genuine_events(client, monkeypatch, kind, obj, plan):
    changes = []
    monkeypatch.setattr(api, "_set_plan", lambda user, new, customer: changes.append((user, new)) or True)
    r = client.post("/stripe-webhook", **stripe_event(kind, {**obj, "metadata": {"user_id": "u1"}}, "whsec_test_only"))
    assert r.status_code == 200 and changes == ([("u1", plan)] if plan else [])


def test_a_google_token_is_not_a_session(client, monkeypatch):
    """Google tokens are exchanged once at /auth/google. Nothing else accepts them, even if Firebase would."""
    monkeypatch.setattr(api, "_firebase_auth", True)
    for key in ("k" * 40, "x" * 40):
        fake = jwt.encode({"uid": "victim", "sub": "victim"}, key, algorithm="HS384")
        for path in ("/billing-info", "/customer-portal", "/refresh-plan"):
            assert client.post(path, json={}, headers={"Authorization": f"Bearer {fake}"}).status_code == 401


# ── RBAC table ───────────────────────────────────────────────

def test_roles_grant_only_what_they_should():
    assert not can(None, Perm.ORG_READ) and not can("root", Perm.ORG_READ)
    assert can("owner", Perm.ADMIN_MANAGE) and not can("admin", Perm.ADMIN_MANAGE)
    assert not can("member", Perm.AUDIT_READ) and can("auditor", Perm.AUDIT_READ)
    for role in ("viewer", "auditor"):
        assert not ROLE_PERMISSIONS[role] & {Perm.SCAN_RUN, Perm.MEMBER_INVITE, Perm.APIKEY_MANAGE}
