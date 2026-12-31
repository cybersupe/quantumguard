"""E-mail, two-step sign-in, Google accounts, saved scans, assets, monitoring, plan and demo."""

import re
import time
import uuid

import pytest

import api
from core import mailer, totp
from services import accounts, assets, business
from services.store import compare, slim
from tests.conftest import needs_db

pytestmark = needs_db
REPO = "https://github.com/acme/shop"


@pytest.fixture
def outbox(monkeypatch):
    """E-mail switched on, with messages captured instead of sent."""
    sent = []
    monkeypatch.setattr(mailer, "transport", lambda: "zoho")
    monkeypatch.setattr(mailer, "send", lambda to, subject, paragraphs, button=None: sent.append((to, subject, paragraphs, button)) or True)
    return sent


@pytest.fixture
def repo(monkeypatch):
    """Serve this folder of files as the GitHub download."""
    import io
    import zipfile
    files = {"a.py": "k = RSA.generate(3072)\nh = hashlib.md5(x)\nc = AESGCM(key)\n"}

    def download(url, token=None):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, text in files.items():
                archive.writestr(f"shop-main/{name}", text)
        return buffer.getvalue(), "acme", "shop"
    monkeypatch.setattr(api, "_download_github_zip", download)
    return files


def token_from(message):
    return re.search(r"#token=(.+)$", message[3][1]).group(1)


def code_for(secret, offset=0):
    return totp.code_at(secret, int(time.time()) // 30 + offset)


def scan(who):
    r = who.call("POST", "/scan-github", json={"github_url": REPO})
    assert r.status_code == 200, r.text
    return r.json()["scan_id"]


# ── E-mail ───────────────────────────────────────────────────

def test_verification_link_works_once(client, person, outbox):
    user = person(verified=False)
    assert user.call("GET", "/auth/me").json()["email_verified"] is False
    token = token_from(outbox[0])
    assert outbox[0][0] == user.email
    assert user.call("POST", "/auth/verify-email", json={"token": token}).status_code == 200
    assert user.call("POST", "/auth/verify-email", json={"token": token}).status_code == 400
    assert user.call("GET", "/auth/me").json()["email_verified"] is True


def test_unverified_people_cannot_join_or_create(person, outbox):
    user = person(verified=False)
    assert user.call("POST", "/org/create", json={"name": "Acme"}).status_code == 403


def test_reset_ends_old_sessions_and_link_dies(client, person, outbox):
    user = person()
    outbox.clear()
    assert client.post("/auth/forgot-password", json={"email": user.email}).status_code == 200
    token = token_from(outbox[0])
    assert user.call("POST", "/auth/verify-email", json={"token": token}).status_code == 400      # wrong purpose
    assert client.post("/auth/reset-password", json={"token": token, "password": "a brand new password"}).status_code == 200
    assert user.call("GET", "/auth/me").status_code == 401
    assert client.post("/auth/login", json={"email": user.email, "password": user.password}).status_code == 401
    assert client.post("/auth/login", json={"email": user.email, "password": "a brand new password"}).status_code == 200
    assert client.post("/auth/reset-password", json={"token": token, "password": "another password 1"}).status_code == 400


def test_newer_link_replaces_older_and_expired_link_fails(client, person, outbox):
    user = person()
    outbox.clear()
    for _ in range(2):
        client.post("/auth/forgot-password", json={"email": user.email})
    old, new = map(token_from, outbox)
    assert client.post("/auth/reset-password", json={"token": old, "password": "a brand new password"}).status_code == 400
    with api.db_cursor() as cur:
        cur.execute("UPDATE email_tokens SET expires_at = NOW() - INTERVAL '1 minute' WHERE user_id = %s", (user.id,))
    assert client.post("/auth/reset-password", json={"token": new, "password": "a brand new password"}).status_code == 400


def test_forgot_password_does_not_reveal_accounts(client, person, outbox):
    user = person()
    outbox.clear()
    known, unknown = (client.post("/auth/forgot-password", json={"email": e}) for e in (user.email, "nobody@example.com"))
    assert (known.status_code, known.json()) == (unknown.status_code, unknown.json()) and len(outbox) == 1


def test_tokens_are_stored_hashed(person, outbox):
    user = person()
    with api.db_cursor() as cur:
        cur.execute("SELECT token_hash FROM email_tokens WHERE user_id = %s", (user.id,))
        assert cur.fetchone()["token_hash"] != token_from(outbox[0])


def test_mail_content_is_escaped_and_headers_are_clean(monkeypatch):
    assert "<script>" not in mailer.render("Hi", ["<script>alert(1)</script>"], ("Go", 'https://x/"><script>'))
    calls = []
    monkeypatch.setattr(mailer, "transport", lambda: "zoho")
    monkeypatch.setattr(mailer, "_zoho_token", lambda: "t")
    monkeypatch.setenv("ZOHO_ACCOUNT_ID", "1"), monkeypatch.setenv("MAIL_FROM", "a@b.c")
    monkeypatch.setattr(mailer.requests, "post", lambda url, **kw: calls.append((url, kw)) or type("R", (), {"status_code": 200})())
    assert mailer.send("x@example.com", "Hello\r\nBcc: evil@example.com", ["Hi"])
    assert "\n" not in calls[0][1]["json"]["subject"] and calls[0][0] == "https://mail.zoho.com/api/accounts/1/messages"
    assert mailer.send("x@example.com,evil@example.com", "Hello", ["Hi"]) is False


# ── Two-step sign-in ─────────────────────────────────────────

@pytest.fixture
def two_step(person):
    user = person()
    assert user.call("POST", "/auth/mfa/setup", json={"password": "wrong password"}).status_code == 403
    user.secret = user.call("POST", "/auth/mfa/setup", json={"password": user.password}).json()["secret"]
    body = user.call("POST", "/auth/mfa/enable", json={"code": code_for(user.secret, -1)}).json()
    user.token, user.recovery = body["session"]["access_token"], body["recovery_codes"]
    return user


def login(client, user):
    return client.post("/auth/login", json={"email": user.email, "password": user.password}).json()


def test_two_step_sign_in(client, two_step):
    first = login(client, two_step)
    assert first.get("mfa_required") and "access_token" not in first
    ticket = first["mfa_token"]
    assert client.get("/auth/me", headers={"Authorization": f"Bearer {ticket}"}).status_code == 401
    assert client.post("/auth/mfa/login", json={"mfa_token": ticket, "code": "000000"}).status_code == 401
    code = code_for(two_step.secret)
    assert client.post("/auth/mfa/login", json={"mfa_token": ticket, "code": code}).json()["access_token"]
    assert client.post("/auth/mfa/login", json={"mfa_token": ticket, "code": code}).status_code == 401, "a code works once"


def test_recovery_code_works_once_and_wrong_codes_lock(client, two_step):
    ticket = login(client, two_step)["mfa_token"]
    use = lambda code: client.post("/auth/mfa/login", json={"mfa_token": ticket, "code": code}).status_code  # noqa: E731
    assert use(two_step.recovery[0]) == 200 and use(two_step.recovery[0]) == 401
    assert [use("111111") for _ in range(4)] == [401] * 4
    assert use(two_step.recovery[1]) == 429


def test_totp_matches_the_rfc_vector():
    assert totp.code_at("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59 // 30) == "287082"


# ── Google ───────────────────────────────────────────────────

def test_google_account_joins_the_same_system(client, google):
    email = f"g-{uuid.uuid4().hex[:8]}@example.com"
    assert google(email, token="bad").status_code == 401 and google(email, verified=False).status_code == 403
    first, second = google(email).json(), google(email).json()
    assert first["user"]["id"] == second["user"]["id"]
    me = client.get("/auth/me", headers={"Authorization": f"Bearer {second['access_token']}"}).json()
    assert me["email_verified"] and me["password_set"] is False


def test_google_owner_evicts_someone_who_squatted_the_address(client, person, google):
    squatter = person("victim", verified=False)
    session = google(squatter.email).json()
    assert session["user"]["id"] == squatter.id
    assert squatter.call("GET", "/auth/me").status_code == 401
    assert client.post("/auth/login", json={"email": squatter.email, "password": squatter.password}).status_code == 401


# ── Saved scans ──────────────────────────────────────────────

def test_saved_report_has_no_code(person, repo):
    user = person()
    saved = user.call("GET", f"/scans/{scan(user)}").json()
    assert {f["vulnerability"] for f in saved["report"]["findings"]} == {"RSA", "MD5"}
    assert "code" not in saved["report"]["findings"][0] and "RSA.generate" not in str(saved["report"]["findings"])
    assert [a["name"] for a in saved["report"]["accepted"]] == ["AES-GCM"]


def test_compare_finds_new_and_fixed_and_ignores_moved_lines(person, repo):
    user = person()
    first = scan(user)
    repo["a.py"] = "\n\n" + repo["a.py"].replace("h = hashlib.md5(x)", "h = hashlib.sha1(x)")
    second = scan(user)
    diff = user.call("GET", f"/scans/{second}/compare/{first}").json()
    assert [f["vulnerability"] for f in diff["added"]] == ["SHA1"] and [f["vulnerability"] for f in diff["fixed"]] == ["MD5"]
    assert diff["unchanged"] == 1


def test_identical_lines_are_counted_separately():
    line = {"file": "a.py", "vulnerability": "MD5", "code": "md5(x)", "confidence": "HIGH", "severity": "HIGH"}
    assert len({f["id"] for f in slim([{**line, "line": 1}, {**line, "line": 2}])}) == 2


def test_scans_are_private(client, person, repo, org):
    mine, stranger = person(), person()
    scan_id = scan(mine)
    for method, path in (("GET", f"/scans/{scan_id}"), ("DELETE", f"/scans/{scan_id}"), ("GET", f"/scans/{scan_id}/compare/{scan_id}")):
        assert stranger.call(method, path).status_code == 404
        assert client.request(method, path).status_code == 401
    shared = scan(org["member"])
    assert org["viewer"].call("GET", f"/scans/{shared}").status_code == 200
    assert org["viewer"].call("DELETE", f"/scans/{shared}").status_code == 403
    assert org["admin"].call("DELETE", f"/scans/{shared}").status_code == 200


def test_overview_and_inventory(person, repo):
    user = person()
    scan(user)
    seen = user.call("GET", "/overview").json()
    assert seen["repositories"][0]["quantum"] == 1 and seen["repositories"][0]["findings"] == 2
    md5 = next(a for a in seen["algorithms"] if a["name"] == "MD5")
    assert md5["targets"][0]["scan_id"] == seen["repositories"][0]["id"] and md5["targets"][0]["uses"] == 1 and md5["targets"][0]["places"][0]["line"] > 0
    rows = {r["name"]: r["status"] for r in user.call("GET", "/inventory").json()["algorithms"]}
    assert rows == {"RSA": "replace_2030", "MD5": "replace_now", "AES-GCM": "acceptable"}


def test_one_finding_can_be_added_to_the_plan(org, repo):
    member, path = org["member"], f"/plan/from-scan/{scan(org['member'])}"
    assert member.call("POST", f"{path}?algorithm=MD5").json()["added"] == 1
    assert member.call("POST", f"{path}?algorithm=MD5").json()["message"] == "This is already in your plan."
    assert member.call("POST", f"{path}?algorithm=DES").status_code == 404
    assert [t["algorithm"] for t in member.call("GET", "/plan").json()["tasks"]] == ["MD5"]
    assert org["viewer"].call("POST", f"{path}?algorithm=RSA").status_code == 403
    assert member.call("POST", path).json()["added"] == 1


def test_report_is_mailed_only_to_yourself(client, person, repo, outbox):
    user = person(verified=False)
    scan_id = scan(user)
    assert user.call("POST", f"/scans/{scan_id}/email").status_code == 403
    user.call("POST", "/auth/verify-email", json={"token": token_from(outbox[0])})
    outbox.clear()
    assert user.call("POST", f"/scans/{scan_id}/email", json={"to": "other@example.com"}).status_code == 200
    assert [m[0] for m in outbox] == [user.email]


def test_saved_scan_cbom_and_old_history_import(person, repo):
    user = person()
    cbom = user.call("GET", f"/scans/{scan(user)}/cbom").json()
    assert {c["name"] for c in cbom["components"]} == {"RSA", "MD5", "AES-GCM"}
    old = {"scans": [{"target": "old/repo", "score": 40, "findings": 3, "created_at": "2026-05-01T00:00:00Z"}]}
    assert user.call("POST", "/auth/import-history", json=old).json()["imported"] == 1
    assert user.call("POST", "/auth/import-history", json=old).json()["imported"] == 0
    assert user.call("GET", "/scans?kind=imported").json()["total"] == 1


# ── Assets and monitoring ────────────────────────────────────

def add(who, kind="repository", target="acme/shop"):
    r = who.call("POST", "/assets", json={"kind": kind, "target": target})
    assert r.status_code == 201, r.text
    return r.json()


def test_monitoring_needs_proof_of_control(org, monkeypatch):
    asset = add(org["member"])
    path = f"/assets/{asset['id']}"
    assert org["member"].call("PATCH", path, json={"schedule": "daily"}).status_code == 409
    monkeypatch.setattr(assets, "_repo_file", lambda target: "something else")
    assert org["member"].call("POST", path + "/verify").status_code == 409
    monkeypatch.setattr(assets, "_repo_file", lambda target: asset["verify_token"] + "\n")
    assert org["member"].call("POST", path + "/verify").status_code == 200
    assert org["member"].call("PATCH", path, json={"schedule": "daily"}).status_code == 200


@pytest.mark.parametrize("target", ["localhost", "127.0.0.1", "10.0.0.1", "a b", "http://[::1]/"])
def test_bad_domains_are_refused(org, target):
    assert org["member"].call("POST", "/assets", json={"kind": "domain", "target": target}).status_code == 400


def test_asset_permissions_and_isolation(client, person, org):
    asset, stranger = add(org["member"]), person("other")
    stranger.call("POST", "/org/create", json={"name": "Other"})
    assert stranger.call("GET", "/assets").json()["assets"] == []
    for method in ("PATCH", "DELETE"):
        assert stranger.call(method, f"/assets/{asset['id']}", json={}).status_code == 404
        assert org["viewer"].call(method, f"/assets/{asset['id']}", json={}).status_code == 403
    assert stranger.call("POST", f"/assets/{asset['id']}/verify").status_code == 404
    assert org["viewer"].call("GET", "/assets").status_code == 200
    assert org["member"].call("POST", "/assets", json={"kind": "repository", "target": "ACME/Shop"}).status_code == 409


@pytest.fixture
def watched(org, monkeypatch):
    with api.db_cursor() as cur:
        cur.execute("UPDATE assets SET schedule = 'off'")
    asset = add(org["owner"])
    monkeypatch.setattr(assets, "_repo_file", lambda target: asset["verify_token"])
    org["owner"].call("POST", f"/assets/{asset['id']}/verify")
    org["owner"].call("PATCH", f"/assets/{asset['id']}", json={"schedule": "daily"})
    return asset


def make_due(asset):
    with api.db_cursor() as cur:
        cur.execute("UPDATE assets SET next_run_at = NOW() - INTERVAL '1 minute' WHERE id = %s", (asset["id"],))


def test_monitor_alerts_only_on_new_findings(org, watched, repo):
    assert assets.run_due() == 1 and assets.run_due() == 0, "not due again until tomorrow"
    assert org["viewer"].call("GET", "/notifications").json()["notifications"] == [], "the first check is the baseline"
    repo["b.py"] = "k = ec.generate_private_key(ec.SECP256R1())\n"
    make_due(watched)
    assets.run_due()
    make_due(watched)
    assets.run_due()
    seen = org["viewer"].call("GET", "/notifications").json()
    assert [n["title"] for n in seen["notifications"]] == ["1 new finding in acme/shop"] and seen["unread"] == 1
    org["viewer"].call("POST", "/notifications/read")
    assert org["viewer"].call("GET", "/notifications").json()["unread"] == 0
    assert org["owner"].call("GET", "/notifications").json()["unread"] == 1


def test_monitor_failure_is_shown_not_hidden(org, watched, monkeypatch):
    monkeypatch.setattr(api, "_download_github_zip", lambda *a: (_ for _ in ()).throw(RuntimeError("secret detail")))
    assets.run_due()
    error = org["owner"].call("GET", "/assets").json()["assets"][0]["last_error"]
    assert error and "secret" not in error


def test_certificate_alert_fires_once_per_step():
    asset = {"target": "example.com"}
    tls = lambda days: {"type": "tls", "grade": "A", "certificate": {"days_until_expiry": days}}  # noqa: E731
    fired = lambda old, new: len(assets._alerts(asset, old and tls(old), tls(new)))  # noqa: E731
    assert [fired(40, 31), fired(31, 30), fired(30, 29), fired(15, 14), fired(8, 7), fired(None, 20)] == [0, 1, 0, 1, 1, 1]


def test_changed_rules_do_not_raise_false_alarms():
    old, new = ({"type": "code", "rules": r, "findings": f} for r, f in ((1, []), (2, [{"id": "x", "vulnerability": "RSA"}])))
    assert [a[0] for a in assets._alerts({"target": "a"}, old, new)] == ["rules"] and compare(old, new)["rules_changed"]    # says so, claims nothing


def test_monitor_endpoint_needs_its_key(client, monkeypatch):
    assert client.post("/internal/monitor").status_code == 404
    monkeypatch.setenv("MONITOR_KEY", "k" * 40)
    assert client.post("/internal/monitor", headers={"X-Monitor-Key": "wrong"}).status_code == 404
    assert client.post("/internal/monitor", headers={"X-Monitor-Key": "k" * 40}).status_code == 200


# ── Plan ─────────────────────────────────────────────────────

def test_plan_follows_the_newest_scan(org, repo, person):
    first = scan(org["member"])
    assert org["viewer"].call("POST", f"/plan/from-scan/{first}").status_code == 403
    assert org["member"].call("POST", f"/plan/from-scan/{first}").json()["added"] == 2
    assert org["member"].call("POST", f"/plan/from-scan/{first}").json()["added"] == 0
    repo["a.py"] = "k = RSA.generate(3072)\n"
    scan(org["member"])
    tasks = {t["algorithm"]: t for t in org["viewer"].call("GET", "/plan").json()["tasks"]}
    assert tasks["MD5"]["uses_left"] == 0 and tasks["RSA"]["uses_left"] == 1
    path = f"/plan/{tasks['RSA']['id']}"
    assert org["member"].call("PATCH", path, json={"owner_email": org["admin"].email, "status": "in_progress", "due_on": "2027-06-01"}).status_code == 200
    assert org["member"].call("PATCH", path, json={"owner_email": "stranger@example.com"}).status_code == 400
    stranger = person()
    stranger.call("POST", "/org/create", json={"name": "Other"})
    assert stranger.call("PATCH", path, json={"status": "done"}).status_code == 404
    assert stranger.call("DELETE", path).status_code == 404


# ── Leaving, ownership, admin, contact, demo ─────────────────

def test_export_and_delete(client, person, repo):
    user = person()
    scan(user)
    data = user.call("GET", "/auth/export").json()
    assert data["profile"]["email"] == user.email and len(data["scans"]) == 1 and "hashed_password" not in str(data)
    assert user.call("POST", "/auth/delete-account", json={"password": "wrong", "confirm": user.email}).status_code == 403
    assert user.call("POST", "/auth/delete-account", json={"password": user.password, "confirm": user.email}).status_code == 200
    assert user.call("GET", "/auth/me").status_code == 401
    with api.db_cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM scan_history WHERE user_id = %s", (user.id,))
        assert cur.fetchone()["n"] == 0


def test_owner_must_hand_over_before_leaving(org):
    owner, admin = org["owner"], org["admin"]
    leave = lambda who: who.call("POST", "/auth/delete-account", json={"password": who.password, "confirm": who.email}).status_code  # noqa: E731
    assert leave(owner) == 409
    assert admin.call("POST", "/org/transfer", json={"email": admin.email}).status_code == 403
    assert owner.call("POST", "/org/transfer", json={"email": admin.email}).status_code == 200
    assert admin.call("GET", "/org/me").json()["role"] == "owner" and owner.call("GET", "/org/me").json()["role"] == "admin"
    assert leave(owner) == 200 and admin.call("GET", "/org/me").status_code == 200


def test_administration_needs_name_address_and_two_step(client, two_step, person, monkeypatch):
    monkeypatch.setenv("PLATFORM_ADMIN_EMAILS", two_step.email)
    assert person().call("GET", "/admin/summary").status_code == 404
    with api.db_cursor() as cur:
        cur.execute("UPDATE users SET email_verified_at = NULL WHERE id = %s", (two_step.id,))
    assert two_step.call("GET", "/admin/summary").status_code == 403
    with api.db_cursor() as cur:
        cur.execute("UPDATE users SET email_verified_at = NOW() WHERE id = %s", (two_step.id,))
    assert two_step.call("GET", "/admin/summary").status_code == 200


def test_contact_does_not_promise_an_answer_nobody_can_give(client, monkeypatch):
    body = {"topic": "demo", "name": "Ann", "email": f"{uuid.uuid4().hex}@example.com", "message": "Hello"}
    monkeypatch.delenv("PLATFORM_ADMIN_EMAILS", raising=False), monkeypatch.delenv("SALES_EMAIL", raising=False)
    lost = client.post("/contact", json=body)
    assert lost.status_code == 503 and "support@quantumguard.site" in lost.json()["detail"]
    monkeypatch.setenv("SALES_EMAIL", "sales@example.com")           # of no use while the server cannot send e-mail
    monkeypatch.setattr("core.mailer.configured", lambda: False)
    assert client.post("/contact", json=body).status_code == 503


def test_contact_saves_and_ignores_bots(client, monkeypatch):
    monkeypatch.setenv("PLATFORM_ADMIN_EMAILS", "admin@example.com")
    body = {"topic": "demo", "name": "Ann", "email": f"{uuid.uuid4().hex}@example.com", "company": "Acme", "message": "Hello"}
    client.post("/contact", json=body), client.post("/contact", json={**body, "email": "bot@example.com", "website": "http://spam"})
    with api.db_cursor() as cur:
        cur.execute("SELECT email FROM leads WHERE email IN (%s, 'bot@example.com')", (body["email"],))
        assert [r["email"] for r in cur.fetchall()] == [body["email"]]


def test_demo_is_real_output_and_read_only(client):
    headers = {"Authorization": f"Bearer {client.post('/demo/session').json()['access_token']}"}
    get = lambda path: client.get(path, headers=headers).json()  # noqa: E731
    assert get("/auth/me")["is_demo"] and len(get("/overview")["repositories"]) == 2 and get("/plan")["tasks"]
    shop = [s for s in get("/scans")["scans"] if s["target"] == "sample/web-shop"]
    assert len(get(f"/scans/{shop[0]['id']}/compare/{shop[1]['id']}")["fixed"]) == 2
    for method, path, body in (("POST", "/auth/change-password", {"current_password": "x", "new_password": "y" * 9}), ("POST", "/auth/logout-all", None),
                               ("POST", "/auth/mfa/setup", {"password": ""}), ("PATCH", "/auth/profile", {"name": "x"}), ("GET", "/auth/export", None),
                               ("POST", "/auth/delete-account", {"password": "", "confirm": business.DEMO_EMAIL}), ("POST", "/org/create", {"name": "Mine"}),
                               ("DELETE", f"/scans/{shop[0]['id']}", None), ("POST", "/assets", {"kind": "domain", "target": "example.com"}),
                               ("POST", "/org/invite", {"email": "a@example.com"}), ("POST", "/org/api-keys", {"name": "k"})):
        assert client.request(method, path, headers=headers, json=body).status_code == 403, path


def test_every_new_endpoint_refuses_strangers(client):
    open_paths = {"/auth/verify-email", "/auth/forgot-password", "/auth/reset-password", "/auth/google", "/auth/google/link", "/auth/mfa/login", "/auth/sso/start", "/auth/sso/callback", "/collector/ca", "/collector/enroll", "/contact", "/demo/session", "/internal/monitor"}
    checked = 0
    for route in api.app.routes:
        module = getattr(getattr(route, "endpoint", None), "__module__", "")
        if module.startswith("services.") and route.path not in open_paths:
            for method in route.methods:
                path = re.sub(r"\{\w+\}", "x", route.path)
                assert client.request(method, path, json={}).status_code == 401, (method, path)
                checked += 1
    assert checked >= 30


def test_api_document_matches_the_code():
    import importlib.util
    from pathlib import Path
    root = Path(__file__).parent.parent
    spec = importlib.util.spec_from_file_location("api_docs", root / "ops/api_docs.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.build() == (root / "docs/API.md").read_text("utf-8"), "Run: python ops/api_docs.py"


def test_dropped_connections_are_replaced(client):
    """Neon and similar services close idle connections. The next visitor must not see an error."""
    with api.db_cursor() as one, api.db_cursor() as two:       # put two connections in the pool
        one.execute("SELECT 1"), two.execute("SELECT 1")
    with api.db_cursor() as cur:
        cur.execute("SELECT pg_backend_pid() AS me")
    api.db_pool._last_used = {k: 0.0 for k in api.db_pool._last_used}     # as if a long pause went by
    import psycopg2
    killer = psycopg2.connect(api.DATABASE_URL)
    killer.autocommit = True
    killer.cursor().execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()")
    killer.close()
    for _ in range(api.db_pool.maxconn + 2):                    # and no slot is lost on the way
        with api.db_cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            assert cur.fetchone()["ok"] == 1


def test_uptime_checks_do_not_wake_the_database(client, monkeypatch):
    monkeypatch.setattr(api, "_db_seen", 0.0)
    assert client.get("/health").json()["db"] == "postgresql"
    monkeypatch.setattr(api, "system_cursor", lambda: (_ for _ in ()).throw(AssertionError("asked again")))
    assert client.get("/health").status_code == 200
    monkeypatch.setattr(api, "_db_seen", 0.0)
    assert client.get("/health").status_code == 503
