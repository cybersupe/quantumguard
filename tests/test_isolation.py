"""QG-10: tenants are kept apart by the database, limits are shared between servers, and scans cannot pile up."""

import subprocess
import sys
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path

import psycopg2
import pytest

import api
from core import totp
from tests.conftest import TEST_DB, needs_db
from tests.test_security import make_zip, upload

pytestmark = [needs_db, pytest.mark.usefixtures("client")]
ROOT = Path(__file__).parent.parent
TENANT = {"users", "scan_history", "organizations", "org_members", "org_invitations", "api_keys", "assets", "plan_tasks", "notifications", "notification_reads", "audit_log", "support_tickets", "support_messages", "report_mails", "collectors", "collector_scans", "collector_runs", "crypto_items", "estate_tasks", "estate_days", "integrations", "integration_events"}
SYSTEM = {"scan_ratings", "email_tokens", "leads", "schema_migrations", "sessions", "identities", "auth_failures", "deployment", "rate_limits", "sso_connections", "sso_domains", "sso_logins", "collector_authority", "collector_nonces"}


@contextmanager
def request_of(**who):
    """What db_cursor() sees while this person's request is handled."""
    token = api._request_scope.set(who)
    try:
        yield
    finally:
        api._request_scope.reset(token)


@pytest.fixture
def two_orgs(client, person):
    """Two organizations with a row in every tenant table."""
    out = []
    for name in ("Acme", "Rival"):
        p = person(name.lower())
        org = p.call("POST", "/org/create", json={"name": name}).json()["org"]["id"]
        p.call("POST", "/org/invite", json={"email": f"{uuid.uuid4().hex}@example.com", "role": "member"})
        p.key = p.call("POST", "/org/api-keys", json={"name": "ci"}).json()["api_key"]
        with api.system_cursor() as cur:
            cur.execute("INSERT INTO scan_history (id, user_id, target, score, findings, org_id) VALUES (%s, %s, %s, 1, 1, %s), (%s, %s, 'private', 1, 1, NULL)", (str(uuid.uuid4()), p.id, name, org, str(uuid.uuid4()), p.id))
            cur.execute("INSERT INTO assets (id, org_id, kind, target, name, verify_token) VALUES (%s, %s, 'domain', 'a.example', 'a', 'x')", (str(uuid.uuid4()), org))
            cur.execute("INSERT INTO plan_tasks (id, org_id, target_key, target, algorithm) VALUES (%s, %s, 'k', 't', 'RSA')", (str(uuid.uuid4()), org))
            cur.execute("INSERT INTO notifications (org_id, kind, title) VALUES (%s, 'tls', 't')", (org,))
            cur.execute("INSERT INTO notification_reads (user_id) VALUES (%s)", (p.id,))
            cur.execute("INSERT INTO support_tickets (id, org_id, user_id, subject, category, shared) VALUES (%s, %s, %s, 's', 'question', TRUE)", (org, org, p.id))
            cur.execute("INSERT INTO report_mails (org_id, user_id, every, next_at) VALUES (%s, %s, 'week', NOW() + INTERVAL '9 days')", (org, p.id))
            cur.execute("INSERT INTO collectors (id, org_id, name) VALUES (%s, %s, 'c')", (org, org))
            cur.execute("INSERT INTO collector_scans (id, org_id, collector_id, kind, authorized_name) VALUES (%s, %s, %s, 'computer', 'x')", (org, org, org))
            cur.execute("INSERT INTO collector_runs (id, org_id, scan_id, collector_id) VALUES (%s, %s, %s, %s)", (org, org, org, org))
            cur.execute("INSERT INTO crypto_items (org_id, collector_id, source, kind, place, key, data) VALUES (%s, %s, 'network', 'port', '10.0.0.1', '1', '{}')", (org, org))
            cur.execute("INSERT INTO estate_tasks (org_id, rule) VALUES (%s, 'tls_old')", (org,))
            cur.execute("INSERT INTO estate_days (org_id, day, data) VALUES (%s, NOW(), '{}')", (org,))
            cur.execute("INSERT INTO integrations (id, org_id, kind, settings, secret) VALUES (%s, %s, 'webhook', '{}', %s)", (org, org, totp.seal("x")))
            cur.execute("INSERT INTO integration_events (org_id, integration_id, event, next_at) VALUES (%s, %s, '{}', NOW() + INTERVAL '9 days')", (org, org))
            cur.execute("INSERT INTO support_messages (id, ticket_id, author_id, body) VALUES (%s, %s, %s, 'private words')", (org, org, p.id))
        p.org = org
        out.append(p)
        api.limiter.reset()
    return out


def rows(table, columns="*"):
    with api.db_cursor() as cur:
        cur.execute(f"SELECT {columns} FROM {table}")          # on purpose without any WHERE: the mistake we guard against
        return cur.fetchall()


def test_every_table_is_either_isolated_or_out_of_reach():
    """Fails when someone adds a table without deciding who may see it."""
    with api.system_cursor() as cur:
        cur.execute("SELECT relname, relrowsecurity FROM pg_class WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace")
        tables = {r["relname"]: r["relrowsecurity"] for r in cur.fetchall()}
    assert set(tables) == TENANT | SYSTEM and all(tables[t] for t in TENANT)
    with request_of():
        for table in SYSTEM:
            with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                rows(table)
        with pytest.raises(psycopg2.errors.InsufficientPrivilege):
            rows("users", "hashed_password")


def test_a_query_without_a_filter_shows_only_your_own_organization(two_orgs):
    acme, rival = two_orgs
    with request_of(user=acme.id):
        for table in TENANT - {"users", "organizations", "notification_reads", "scan_history", "support_messages"}:
            assert {r["org_id"] for r in rows(table)} == {acme.org}, table
        assert {r["target"] for r in rows("scan_history")} == {"Acme", "private"} and {r["user_id"] for r in rows("scan_history")} == {acme.id}
        assert [r["id"] for r in rows("organizations")] == [acme.org] and [r["user_id"] for r in rows("notification_reads")] == [acme.id]
        assert [r["id"] for r in rows("users", "id")] == [acme.id]
        assert [r["ticket_id"] for r in rows("support_messages")] == [acme.org]
    with request_of(key_org=rival.org):
        assert {r["target"] for r in rows("scan_history")} == {"Rival"}
    with request_of():                                         # a request from nobody
        assert not any(rows(t, "1") for t in TENANT - {"notification_reads"})


def test_nobody_can_change_or_plant_rows_elsewhere(two_orgs):
    acme, rival = two_orgs
    with request_of(user=acme.id):
        for table in ("scan_history", "assets", "api_keys", "plan_tasks", "org_members"):
            with api.db_cursor() as cur:
                cur.execute(f"DELETE FROM {table} WHERE org_id = %s", (rival.org,))
                assert cur.rowcount == 0
        for sql, args in (("INSERT INTO scan_history (id, user_id, target, score, findings, org_id) VALUES ('x', %s, 'x', 1, 1, %s)", (acme.id, rival.org)),
                          ("INSERT INTO org_members (id, org_id, user_id, user_email, role) VALUES ('x', %s, %s, 'x', 'admin')", (rival.org, acme.id)),
                          ("UPDATE assets SET org_id = %s", (rival.org,)),
                          ("INSERT INTO support_messages (id, ticket_id, author_id, body) VALUES ('x', %s, %s, 'x')", (rival.org, acme.id)),
                          ("INSERT INTO support_messages (id, ticket_id, author_id, from_staff, body) VALUES ('x', %s, %s, TRUE, 'I am support')", (acme.org, acme.id)), ("INSERT INTO scan_history (id, user_id, target, score, findings) VALUES ('x', %s, 'x', 1, 1)", (rival.id,))):
            with pytest.raises(psycopg2.errors.InsufficientPrivilege), api.db_cursor() as cur:
                cur.execute(sql, args)


def test_a_connection_does_not_remember_the_last_person(two_orgs):
    acme, rival = two_orgs
    for p in (acme, rival, acme):
        with request_of(user=p.id):
            assert {r["org_id"] for r in rows("assets")} == {p.org}
    assert {acme.org, rival.org} <= {r["org_id"] for r in rows("assets")}          # outside requests: scheduled work


def test_the_app_itself_is_still_safe_when_its_own_filter_is_broken(two_orgs, monkeypatch):
    """The application's check is switched off on purpose. The database still says no."""
    from services import scans
    acme, rival = two_orgs
    monkeypatch.setattr(scans, "scope", lambda user: ("TRUE", {"user": user["id"], "org": None}))
    assert {s["target"] for s in acme.call("GET", "/scans?limit=200").json()["scans"]} == {"Acme", "private"}
    with api.system_cursor() as cur:
        cur.execute("SELECT id FROM scan_history WHERE org_id = %s", (rival.org,))
        theirs = cur.fetchone()["id"]
    assert acme.call("GET", f"/scans/{theirs}").status_code == 404 and acme.call("DELETE", f"/scans/{theirs}").status_code == 404


def test_leaving_still_revokes_keys(client, org):
    admin = org["admin"]
    key = admin.call("POST", "/org/api-keys", json={"name": "mine"}).json()["api_key"]
    assert admin.call("DELETE", f"/org/member/{admin.email}").status_code == 200
    assert client.get("/ratings/summary").status_code == 200
    assert upload(client, make_zip({"a.py": "x = 1"}), headers={"X-API-Key": key}).status_code == 401


@pytest.mark.parametrize("may_create_roles", [True, False])
def test_database_accounts_that_are_not_superusers(may_create_roles):
    """Neon gives CREATEROLE. Where a host does not, the service starts, says so, and checks access in the application."""
    name = f"iso_{uuid.uuid4().hex[:8]}"
    admin = psycopg2.connect(TEST_DB)
    admin.autocommit = True
    cur = admin.cursor()
    try:
        cur.execute(f"CREATE ROLE {name} LOGIN {'CREATEROLE BYPASSRLS' if may_create_roles else ''} PASSWORD 'x'")
        if may_create_roles:                                     # as if this account had created it
            cur.execute(f"GRANT quantumguard_tenant TO {name} WITH ADMIN OPTION")
        cur.execute(f"CREATE DATABASE {name} OWNER {name}")
        url = TEST_DB.rsplit("/", 1)[0].split("://")[0] + f"://{name}:x@" + TEST_DB.rsplit("/", 1)[0].split("@")[1] + f"/{name}"
        code = ("import api\napi.init_db()\nprint(api.health()['tenant_isolation'])\n"
                "t = api._request_scope.set({'user': 'u'})\nwith api.db_cursor() as c:\n    c.execute('SELECT current_user AS u'); print(c.fetchone()['u'])")
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True,
                           env={"PATH": "/usr/bin:/bin", "JWT_SECRET_KEY": "k" * 40, "DATABASE_URL": url, "ENVIRONMENT": "test"})
        assert r.stdout.split("\n")[:2] == (["database", "quantumguard_tenant"] if may_create_roles else ["application only", name]), r.stderr[-800:]
        assert ("TENANT ISOLATION IS ONLY" in r.stderr) is not may_create_roles
    finally:
        cur.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        cur.execute(f"DROP ROLE IF EXISTS {name}")
        admin.close()


# ── Limits shared between servers ────────────────────────────

def test_limits_count_across_servers_and_survive_a_restart(client):
    from core.limitstore import DatabaseStorage
    one, two, key = DatabaseStorage("quantumguard-db://"), DatabaseStorage("quantumguard-db://"), uuid.uuid4().hex
    assert [one.incr(key, 60), two.incr(key, 60), one.incr(key, 60)] == [1, 2, 3] and two.get(key) == 3
    with api.system_cursor() as cur:
        cur.execute("UPDATE rate_limits SET expires_at = NOW() - INTERVAL '1 second' WHERE key = %s", (key,))
    assert two.get(key) == 0 and one.incr(key, 60) == 1
    assert type(api.limiter._storage).__name__ == "DatabaseStorage"


def test_simultaneous_requests_are_all_counted(client):
    from core.limitstore import DatabaseStorage
    store, key, seen = DatabaseStorage("quantumguard-db://"), uuid.uuid4().hex, []
    threads = [threading.Thread(target=lambda: seen.extend(store.incr(key, 60) for _ in range(20))) for _ in range(8)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert sorted(seen) == list(range(1, 161))


# ── Too many scans at once ───────────────────────────────────

def test_busy_server_says_so_and_recovers(client, monkeypatch):
    monkeypatch.setattr(api, "SLOT_WAIT_SECONDS", 0.05)
    taken = [api.SCAN_SLOTS.acquire(timeout=1) for _ in range(api.SCAN_SLOTS._initial_value)]
    try:
        assert all(taken)
        r = upload(client, make_zip({"a.py": "x = 1"}))
        assert r.status_code == 503 and "try again" in r.json()["detail"]
        assert client.get("/health").status_code == 200
    finally:
        [api.SCAN_SLOTS.release() for _ in taken]
    assert upload(client, make_zip({"a.py": "x = 1"})).status_code == 200


def test_a_failing_scan_gives_its_slot_back(client, monkeypatch):
    monkeypatch.setattr(api, "SLOT_WAIT_SECONDS", 0.05)
    for _ in range(api.SCAN_SLOTS._initial_value + 2):
        assert upload(client, b"not a zip").status_code == 400
        api.limiter.reset()
    assert upload(client, make_zip({"a.py": "x = 1"})).status_code == 200
