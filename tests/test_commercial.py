"""Support requests, the organization's plan, accepted risks, the risk report and the audit export."""

import datetime
import json
import types
import uuid

import pytest

import api
from core.migrations import LOCKED_HASH
from services import assets, billing
from tests.conftest import needs_db
from tests.test_security import make_zip, stripe_event, upload

pytestmark = [needs_db, pytest.mark.usefixtures("client")]
RUN = uuid.uuid4().hex[:8]
SOON = (datetime.date.today() + datetime.timedelta(days=90)).isoformat()


@pytest.fixture
def staff(person, monkeypatch):
    p = person("staff")
    monkeypatch.setenv("PLATFORM_ADMIN_EMAILS", p.email)
    with api.system_cursor() as cur:            # two-step sign-in is on: administration insists on it
        cur.execute("UPDATE users SET mfa_password_hash = hashed_password, hashed_password = %s, totp_enabled_at = NOW() WHERE id = %s", (LOCKED_HASH, p.id))
    return p


def ask(p, **more):
    return p.call("POST", "/support", json={"subject": "Scan stops", "category": "problem", "body": "It stops at 60 seconds.", **more})


# ── Support ──────────────────────────────────────────────────

def test_support_refuses_when_nobody_could_answer(person, monkeypatch):
    monkeypatch.delenv("PLATFORM_ADMIN_EMAILS", raising=False)
    p = person()
    assert ask(p).status_code == 503 and p.call("GET", "/support").json() | {"email": 0} == {"tickets": [], "open_for_requests": False, "email": 0}


def test_a_request_is_answered_and_closed(person, staff, monkeypatch):
    sent = []
    monkeypatch.setattr("core.mailer.send", lambda to, title, lines, button=None: sent.append((to, title, " ".join(lines))))
    p = person()
    ticket = ask(p).json()["id"]
    assert [t["email"] for t in staff.call("GET", "/admin/support?status=open").json()["tickets"] if t["id"] == ticket] == [p.email]
    assert staff.call("POST", f"/admin/support/{ticket}/messages", json={"body": "Try a smaller folder."}).status_code == 201
    seen = p.call("GET", f"/support/{ticket}").json()
    assert seen["status"] == "answered" and [m["from_staff"] for m in seen["messages"]] == [False, True] and seen["messages"][1]["author"] == "QuantumGuard support"
    assert staff.email not in json.dumps(seen)                              # customers do not see who in the team answered
    assert sent[-1][0] == p.email and "smaller folder" not in sent[-1][2]     # the answer stays in the app
    assert p.call("POST", f"/support/{ticket}/close").status_code == 200
    assert p.call("POST", f"/support/{ticket}/messages", json={"body": "Again"}).status_code == 201
    assert p.call("GET", f"/support/{ticket}").json()["status"] == "open"
    export = p.call("GET", "/auth/export").json()
    assert [m["body"] for m in export["support"]] == ["It stops at 60 seconds.", "Try a smaller folder.", "Again"]


def test_who_can_read_a_request(org, person, staff):
    private, shared = ask(org["member"]).json()["id"], ask(org["member"], share=True).json()["id"]
    for who, sees in (("member", {private, shared}), ("owner", {shared}), ("admin", {shared}), ("auditor", set()), ("viewer", set())):
        assert {t["id"] for t in org[who].call("GET", "/support").json()["tickets"]} == sees, who
        for ticket in (private, shared):
            assert org[who].call("GET", f"/support/{ticket}").status_code == (200 if ticket in sees else 404)
            assert org[who].call("POST", f"/support/{ticket}/messages", json={"body": "x"}).status_code == (201 if ticket in sees else 404)
    outsider = person()
    assert outsider.call("GET", f"/support/{shared}").status_code == 404 and outsider.call("POST", f"/support/{shared}/close").status_code == 404
    for path in ("/admin/support", f"/admin/support/{shared}"):
        assert org["owner"].call("GET", path).status_code == 404
    assert org["owner"].call("POST", f"/admin/support/{shared}/messages", json={"body": "I am staff"}).status_code == 404


def test_requests_have_limits_and_leave_with_the_account(person, staff):
    p = person()
    assert ask(p, body="   ").status_code == 400 and ask(p, subject="x").status_code == 422
    ticket = ask(p).json()["id"]
    assert p.call("POST", "/auth/delete-account", json={"confirm": p.email, "password": p.password}).status_code == 200
    with api.system_cursor() as cur:
        cur.execute("SELECT (SELECT COUNT(*) FROM support_tickets WHERE id = %s) + (SELECT COUNT(*) FROM support_messages WHERE ticket_id = %s) AS n", (ticket, ticket))
        assert cur.fetchone()["n"] == 0


# ── The organization's plan ──────────────────────────────────

class Shop:
    """A stand-in for Stripe that holds subscriptions, as Stripe does."""
    api_key = "sk_test"

    def __init__(self):
        self.subs, self.made = {}, []
        make = lambda **k: self.made.append(k) or types.SimpleNamespace(url="https://checkout.stripe.example/1")  # noqa: E731
        self.checkout = types.SimpleNamespace(Session=types.SimpleNamespace(create=make))
        self.billing_portal = types.SimpleNamespace(Session=types.SimpleNamespace(create=lambda customer, **k: types.SimpleNamespace(url=f"https://portal/{customer}")))
        import stripe
        self.Webhook = stripe.Webhook
        self.Subscription = types.SimpleNamespace(retrieve=lambda i: stripe.Subscription.construct_from(self.subs[i], "sk_test"))
        self.Price = types.SimpleNamespace(retrieve=lambda i: {"unit_amount": 12300, "currency": "usd", "recurring": {"interval": "month"}})

    def put(self, name, org_id, status, **more):
        self.subs[name] = {"id": name, "object": "subscription", "status": status, "customer": "cus_1", "metadata": {"org_id": org_id},
                           "items": {"data": [{"current_period_end": 1900000000}]}, "cancel_at_period_end": False, **more}
        return self.subs[name]


@pytest.fixture
def shop(monkeypatch):
    s = Shop()
    monkeypatch.setattr(api, "stripe", s), monkeypatch.setattr(api, "BILLING_ENABLED", True), monkeypatch.setenv("STRIPE_TEAM_PRICE_ID", "price_1")
    billing._price.update(until=0.0)
    yield s
    billing._price.update(value=None, until=0.0)


def tell(client, kind, obj):
    return client.post("/stripe-webhook", **stripe_event(kind, obj, "whsec_test_only"))


def test_nothing_is_for_sale_during_the_beta(org):
    d = org["owner"].call("GET", "/org/subscription").json()
    assert (d["plan"], d["on_sale"], d["price"], d["used"]["members"]) == ("free", False, None, 5)
    assert org["owner"].call("POST", "/org/subscription/checkout").status_code == 403


def test_only_the_owner_buys(org, shop):
    for who in ("admin", "member", "auditor", "viewer"):
        assert org[who].call("POST", "/org/subscription/checkout").status_code == 403 and org[who].call("POST", "/org/subscription/portal").status_code == 403
        assert org[who].call("GET", "/org/subscription").json()["can_manage"] is False
    assert org["owner"].call("GET", "/org/subscription").json()["price"] == {"amount": 12300, "currency": "usd", "interval": "month"}
    assert org["owner"].call("POST", "/org/subscription/checkout").json()["url"].startswith("https://checkout")
    org_id = org["owner"].call("GET", "/org/me").json()["org"]["id"]
    assert shop.made[0]["metadata"] == shop.made[0]["subscription_data"]["metadata"] == {"org_id": org_id}


def test_paying_raises_the_limits_and_cancelling_lowers_them(client, org, shop, monkeypatch):
    owner = org["owner"]
    org_id = owner.call("GET", "/org/me").json()["org"]["id"]
    sub = shop.put(f"sub_1{RUN}", org_id, "active")
    assert tell(client, "checkout.session.completed", {"object": "checkout.session", "subscription": f"sub_1{RUN}", "metadata": {"org_id": org_id}}).status_code == 200
    d = owner.call("GET", "/org/subscription").json()
    assert (d["plan"], d["name"], d["status"], d["assets"]) == ("pro", "Team", "active", billing.PLANS["pro"]["assets"]) and d["period_end"]
    assert owner.call("GET", "/assets").json()["limit"] == billing.PLANS["pro"]["assets"]
    assert owner.call("POST", "/org/subscription/checkout").status_code == 409
    assert owner.call("POST", "/org/subscription/portal").json()["url"].endswith("cus_1")
    assert owner.call("POST", "/auth/delete-account", json={"confirm": owner.email, "password": owner.password}).status_code == 409
    # members get the larger allowance too
    from core.ratelimit import DAILY_SCANS
    monkeypatch.setitem(DAILY_SCANS, "free", 1)
    assert [upload(client, make_zip({"a.py": "x = 1"}), headers=org["member"].headers).status_code for _ in range(2)] == [200, 200]
    sub["status"] = "canceled"
    assert tell(client, "customer.subscription.deleted", sub).status_code == 200
    assert owner.call("GET", "/org/subscription").json()["plan"] == "free"


def test_late_repeated_and_foreign_events(client, org, person, shop):
    org_id = org["owner"].call("GET", "/org/me").json()["org"]["id"]
    plan = lambda: org["owner"].call("GET", "/org/subscription").json()["plan"]  # noqa: E731
    now = shop.put(f"sub_1b{RUN}", org_id, "active")
    # The event says "canceled" but is old: Stripe itself says active
    tell(client, "customer.subscription.updated", {**now, "status": "canceled"})
    assert plan() == "pro"
    # An earlier subscription ends after a new one began
    shop.put(f"sub_0b{RUN}", org_id, "canceled")
    tell(client, "customer.subscription.deleted", shop.subs[f"sub_0b{RUN}"])
    assert plan() == "pro"
    # Someone else's subscription cannot pay for this organization
    now["status"] = "canceled"
    tell(client, "customer.subscription.deleted", now)
    shop.put(f"sub_9b{RUN}", str(uuid.uuid4()), "active")
    tell(client, "checkout.session.completed", {"object": "checkout.session", "subscription": f"sub_9b{RUN}", "metadata": {"org_id": org_id}})
    assert plan() == "free"
    # Stripe cannot be asked: say so, and it repeats the event
    assert tell(client, "customer.subscription.updated", {"id": "sub_unknown", "metadata": {"org_id": org_id}}).status_code == 503


# ── Accepted risks and the report ────────────────────────────

@pytest.fixture
def planned(client, org):
    code = {"app/keys.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", "app/h.py": "import hashlib\nhashlib.md5(b'x')\n"}
    assert upload(client, make_zip(code), headers=org["member"].headers).status_code == 200
    scan = org["member"].call("GET", "/scans").json()["scans"][0]["id"]
    org["member"].call("POST", f"/plan/from-scan/{scan}")
    org["tasks"] = {t["algorithm"]: t["id"] for t in org["member"].call("GET", "/plan").json()["tasks"]}
    return org


def test_accepting_a_risk_needs_a_reason_a_date_and_the_right_role(planned):
    path, good = f"/plan/{planned['tasks']['RSA']}", {"status": "accepted", "accept_reason": "Replaced with the new gateway in May.", "accept_until": SOON}
    for who in ("member", "auditor", "viewer"):
        assert planned[who].call("PATCH", path, json=good).status_code == 403
    admin = planned["admin"]
    for bad in ({"status": "accepted"}, {**good, "accept_reason": "short"}, {**good, "accept_until": None}, {**good, "accept_until": "2020-01-01"}, {**good, "accept_until": "2099-01-01"}):
        assert admin.call("PATCH", path, json=bad).status_code == 400
    assert admin.call("PATCH", path, json=good).status_code == 200
    report = planned["viewer"].call("GET", "/risk-report").json()
    assert [(a["algorithm"], a["accept_until"], a["review_now"]) for a in report["accepted"]] == [("RSA", SOON, False)]
    # Going back to work clears it
    assert planned["member"].call("PATCH", path, json={"status": "in_progress"}).status_code == 200
    task = next(t for t in admin.call("GET", "/plan").json()["tasks"] if t["algorithm"] == "RSA")
    assert (task["accept_reason"], task["accept_until"], task["accepted_by"]) == ("", None, None)


def test_an_accepted_risk_comes_back_for_review_once(planned):
    planned["admin"].call("PATCH", f"/plan/{planned['tasks']['RSA']}", json={"status": "accepted", "accept_reason": "Old system, off next year.", "accept_until": SOON})
    with api.system_cursor() as cur:
        cur.execute("UPDATE plan_tasks SET accept_until = CURRENT_DATE - 1 WHERE id = %s", (planned["tasks"]["RSA"],))
    assets.remind_accepted(), assets.remind_accepted()
    alerts = [n["title"] for n in planned["member"].call("GET", "/notifications").json()["notifications"]]
    assert alerts == ["Accepted risk to review: RSA"]
    assert planned["owner"].call("GET", "/risk-report").json()["accepted"][0]["review_now"] is True


def test_the_report_counts_only_what_was_found(client, planned, person):
    owner = planned["owner"]
    planned["member"].call("PATCH", f"/plan/{planned['tasks']['MD5']}", json={"due_on": "2026-01-01"})
    r = owner.call("GET", "/risk-report").json()
    assert (r["totals"]["weak"], r["totals"]["quantum"], r["totals"]["projects"]) == (1, 2, 1) and r["projects"][0]["before"] is None
    assert [t["algorithm"] for t in r["tasks"]["overdue"]] == ["MD5"] and r["tasks"]["no_owner"] == 2
    # A second scan of the same target without MD5 shows the change
    upload(client, make_zip({"app/keys.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"}), headers=planned["member"].headers)
    p = owner.call("GET", "/risk-report").json()["projects"][0]
    assert (p["weak"], p["before"]["weak"], p["quantum"], p["before"]["quantum"]) == (0, 1, 2, 2)
    assert person().call("GET", "/risk-report").status_code == 404


# ── Audit log ────────────────────────────────────────────────

def test_audit_filters_and_export(planned):
    auditor = planned["auditor"]
    kinds = {e["action"] for e in auditor.call("GET", "/org/audit-log?kind=plan.").json()["events"]}
    assert kinds == {"plan.add"}
    assert {e["actor_email"] for e in auditor.call("GET", f"/org/audit-log?who={planned['member'].email}").json()["events"]} == {planned["member"].email}
    assert auditor.call("GET", "/org/audit-log?kind=%25").json()["events"] == []          # a wildcard is only a character
    assert planned["member"].call("GET", "/org/audit-log/export").status_code == 403
    out = auditor.call("GET", "/org/audit-log/export").json()
    assert out["more"] is False and len(out["events"]) > 5
    assert auditor.call("GET", "/org/audit-log?kind=org.audit_export").json()["events"]
