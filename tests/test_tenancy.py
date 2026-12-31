"""Organisations, roles, API keys, audit log and tenant isolation, on real PostgreSQL."""

import concurrent.futures
import psycopg2
import psycopg2
import pytest

import api
from tests.conftest import TEST_DB, needs_db
from tests.test_security import make_zip, upload

pytestmark = needs_db


def record(person, target, score=50):
    org = api.db_get_membership(person.id)
    api.db_save_scan(person.id, person.email, target, score, 1, org_id=org["id"] if org else None)


def test_permission_matrix(org):
    expected = {
        ("GET", "/org/me"): {"owner", "admin", "member", "auditor", "viewer"},
        ("GET", "/org/scans"): {"owner", "admin", "member", "auditor", "viewer"},
        ("GET", "/org/api-keys"): {"owner", "admin"},
        ("GET", "/org/audit-log"): {"owner", "admin", "auditor"},
    }
    for (method, path), allowed in expected.items():
        for role, person in org.items():
            assert person.call(method, path).status_code == (200 if role in allowed else 403), (role, path)


def test_role_escalation_is_blocked(org):
    invite = lambda who, role: org[who].call("POST", "/org/invite", json={"email": "new@example.com", "role": role}).status_code
    assert [invite("member", "viewer"), invite("viewer", "viewer"), invite("admin", "admin"), invite("owner", "owner")] == [403, 403, 403, 400]
    promote = lambda who, target: org[who].call("PATCH", f"/org/member/{org[target].email}", json={"role": "admin"}).status_code
    assert [promote("admin", "admin"), promote("member", "member"), promote("owner", "owner")] == [403, 403, 400]
    remove = lambda who, target: org[who].call("DELETE", f"/org/member/{org[target].email}").status_code
    assert [remove("member", "viewer"), remove("admin", "owner")] == [403, 400]
    assert promote("owner", "member") == 200
    assert remove("admin", "member") == 403            # an admin cannot remove another admin
    assert remove("admin", "viewer") == 200 and remove("auditor", "auditor") == 200


def test_nobody_joins_without_accepting(client, org, person):
    target = person("target")
    invite = org["owner"].call("POST", "/org/invite", json={"email": target.email}).json()
    record(target, "https://github.com/private/thing")
    assert target.call("GET", "/org/me").status_code == 404
    assert org["owner"].call("GET", "/org/scans").json()["scans"] == []
    assert person("thief").call("GET", "/org/invitations").json()["invitations"] == []
    assert person("thief").call("POST", f"/org/invitations/{invite['invitation_id']}/accept").status_code == 404
    assert target.call("GET", "/org/invitations").json()["invitations"][0]["org_name"] == "Acme"
    assert target.call("POST", f"/org/invitations/{invite['invitation_id']}/decline").status_code == 200
    assert target.call("POST", f"/org/invitations/{invite['invitation_id']}/accept").status_code == 404


def test_invite_does_not_reveal_whether_an_account_exists(org, person):
    ask = lambda email: org["owner"].call("POST", "/org/invite", json={"email": email})
    known, unknown = person("known").email, "nobody-here@example.com"
    a, b = ask(known), ask(unknown)
    assert a.status_code == b.status_code == 200
    assert a.json()["message"].replace(known, "") == b.json()["message"].replace(unknown, "")


def test_tenants_are_isolated(client, org, person):
    rival = person("rival")
    rival.call("POST", "/org/create", json={"name": "Rival"})
    record(org["member"], "https://github.com/acme/secret")
    key = org["owner"].call("POST", "/org/api-keys", json={"name": "ci"}).json()
    for path in ("/org/me", "/org/scans", "/org/api-keys", "/org/audit-log", "/auth/history"):
        text = rival.call("GET", path).text
        assert "acme/secret" not in text and key["id"] not in text and org["member"].email not in text, path
    assert rival.call("DELETE", f"/org/api-keys/{key['id']}").status_code == 404
    assert rival.call("DELETE", f"/org/member/{org['member'].email}").status_code == 404
    assert rival.call("PATCH", f"/org/member/{org['member'].email}", json={"role": "viewer"}).status_code == 404


def test_removed_member_loses_access_at_once(org):
    org["owner"].call("DELETE", f"/org/member/{org['member'].email}")
    assert org["member"].call("GET", "/org/scans").status_code == 404


def test_api_key_lifecycle(client, org):
    made = org["admin"].call("POST", "/org/api-keys", json={"name": "ci"}).json()
    key, z = {"X-API-Key": made["api_key"]}, make_zip({"a.py": "import hashlib\nhashlib.md5(b'x')\n"})
    assert upload(client, z, headers=key).status_code == 200
    assert org["viewer"].call("GET", "/org/scans").json()["scans"][0]["user_email"] == "api-key:ci"
    assert made["api_key"] not in org["admin"].call("GET", "/org/api-keys").text
    with api.db_cursor() as cur:
        cur.execute("SELECT * FROM api_keys WHERE id = %s", (made["id"],))
        assert made["api_key"] not in str(dict(cur.fetchone()))
    assert client.get("/org/me", headers=key).status_code == 401       # keys scan; they do not administer
    assert org["admin"].call("DELETE", f"/org/api-keys/{made['id']}").status_code == 200
    assert upload(client, z, headers=key).status_code == 401
    assert upload(client, z, headers={"X-API-Key": "quantumguard-secret-2026"}).status_code == 401


def test_expired_api_key_is_refused(client, org):
    made = org["owner"].call("POST", "/org/api-keys", json={"name": "old"}).json()
    with api.db_cursor() as cur:
        cur.execute("UPDATE api_keys SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = %s", (made["id"],))
    assert upload(client, make_zip({"a.py": ""}), headers={"X-API-Key": made["api_key"]}).status_code == 401


def test_audit_log_records_and_cannot_be_edited(org):
    org["viewer"].call("GET", "/org/api-keys")
    events = org["auditor"].call("GET", "/org/audit-log").json()["events"]
    actions = {(e["action"], e["outcome"]) for e in events}
    assert {("org.create", "success"), ("org.invitation_accept", "success"), ("access.denied", "denied")} <= actions
    for sql in ("DELETE FROM audit_log", "UPDATE audit_log SET action = 'x'"):
        with pytest.raises(psycopg2.errors.RaiseException), api.db_cursor() as cur:
            cur.execute(sql)


def test_viewer_scans_stay_private(client, org):
    upload(client, make_zip({"a.py": "x"}), headers=org["viewer"].headers)
    assert org["owner"].call("GET", "/org/scans").json()["scans"] == []
    assert org["viewer"].call("GET", "/auth/history").json()["total"] == 1


def test_concurrent_joins_leave_one_membership(person):
    p = person("racer")
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda i: p.call("POST", "/org/create", json={"name": f"Org {i}"}).status_code, range(5)))
    assert sorted(codes) == [200, 409, 409, 409, 409]


def test_webhook_updates_the_database_plan(person):
    p = person()
    assert api._set_plan(p.id, "pro", "cus_1") and p.call("GET", "/auth/me").json()["plan"] == "pro"
    assert api._set_plan("missing", "pro") is False


def test_upgrade_from_v2_schema_keeps_data():
    """init_db must be safe to run again on an existing database."""
    before = api.db_pool
    with api.db_cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM users"); count = cur.fetchone()["n"]
    try:
        api.init_db()
        with api.db_cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM users"); assert cur.fetchone()["n"] == count
    finally:
        api.db_pool.closeall(); api.db_pool = before


def test_unusable_database_stops_startup(monkeypatch):
    before = api.db_pool
    monkeypatch.setattr(api, "DATABASE_URL", "postgresql://nobody@127.0.0.1:1/none")
    try:
        with pytest.raises(RuntimeError):
            api.init_db()
    finally:
        api.db_pool = before


def test_connections_that_the_database_closed_are_replaced(client):
    """Neon and similar services close idle connections. The next visitor must not see an error."""
    with api.db_cursor() as cur:
        cur.execute("SELECT pg_backend_pid() AS me")
        mine = cur.fetchone()["me"]
    with psycopg2.connect(TEST_DB) as admin, admin.cursor() as cur:
        cur.execute("SELECT pg_terminate_backend(%s)", (mine,))
    if hasattr(api.db_pool, "_last_used"):
        api.db_pool._last_used = {k: v - 60 for k, v in api.db_pool._last_used.items()}      # a quiet minute has passed
    for _ in range(12):
        assert client.post("/auth/login", json={"email": "nobody@example.com", "password": "x"}).status_code in (401, 429)
