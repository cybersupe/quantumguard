"""Messages are really delivered to a mail server, over an encrypted connection with a checked certificate."""

import re
import time
from pathlib import Path

import pytest

import api
from core import brand, mailer
from tests.conftest import Person, needs_db
from tests.mailbox import NAME, WORD, Mailbox

pytestmark = needs_db
OLD = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0"}


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    box = Mailbox(Path(tmp_path_factory.mktemp("mail")))
    yield box
    box.server.stop()


@pytest.fixture
def post(server, monkeypatch):
    server.mail.clear()
    for k, v in {"SMTP_HOST": "localhost", "SMTP_PORT": str(server.port), "SMTP_USER": NAME, "SMTP_PASSWORD": WORD, "MAIL_FROM": f"QuantumGuard <{NAME}>", "SSL_CERT_FILE": server.cert}.items():
        monkeypatch.setenv(k, v)

    def wait(to, subject):
        for _ in range(100):
            found = [m for m in server.mail if m["to"] == [to] and subject in m["subject"]]
            if found:
                return found[-1]
            time.sleep(0.05)
        raise AssertionError(f"no '{subject}' for {to}: {[(m['to'], m['subject']) for m in server.mail]}")
    return wait


def link(message, page):
    return re.search(rf"{re.escape(brand.SITE)}/{page}#token=([\w-]+)", message["text"]).group(1)


def test_confirming_an_address_from_the_message(client, post):
    p = Person(client, "new", verified=False)
    m = post(p.email, "Confirm your e-mail address")
    assert NAME in m["from"] and brand.COMPANY in m["html"]
    token = link(m, "verify-email")
    assert p.call("GET", "/auth/me").json()["email_verified"] is False
    assert p.call("POST", "/auth/verify-email", json={"token": token}).status_code == 200
    assert p.call("GET", "/auth/me").json()["email_verified"] is True and p.call("POST", "/auth/verify-email", json={"token": token}).status_code == 400


def test_a_new_password_from_the_message(client, person, post):
    p = person("forgetful")
    assert client.post("/auth/forgot-password", json={"email": p.email}).json() == client.post("/auth/forgot-password", json={"email": "nobody@example.com"}).json()
    token = link(post(p.email, "Choose a new password"), "reset-password")
    assert client.post("/auth/reset-password", json={"token": token, "password": "a brand new password"}).status_code == 200
    changed = post(p.email, "Your password was changed")
    assert "a brand new password" not in changed["text"] and "UTC, from" in changed["text"]
    assert p.call("GET", "/auth/me").status_code == 401 and client.post("/auth/reset-password", json={"token": token, "password": "another password"}).status_code == 400
    assert client.post("/auth/login", json={"email": p.email, "password": "a brand new password"}).status_code == 200


def test_security_messages(client, person, post, server, monkeypatch):
    from core import totp
    p = person("careful")
    login = lambda agent, ip: client.post("/auth/login", json={"email": p.email, "password": p.password}, headers={"User-Agent": agent})  # noqa: E731
    seen = {"ip": "203.0.113.1"}
    monkeypatch.setattr("core.sessions.client_ip", lambda r: seen["ip"]), monkeypatch.setattr("services.accounts.client_ip", lambda r: seen["ip"])
    login(OLD["User-Agent"], None)
    assert "Chrome on Windows" in post(p.email, "New sign-in")["text"]
    server.mail.clear()
    seen["ip"] = "198.51.100.9"
    login(OLD["User-Agent"], None)                                   # same kind of browser, another address: people travel
    login("Mozilla/5.0 (iPhone) Safari/600", None)                   # another device at a known address
    time.sleep(0.4)
    assert not server.mail
    seen["ip"] = "192.0.2.77"
    login("Mozilla/5.0 (X11; Linux) Firefox/130.0", None)
    assert "192.0.2.77 with Firefox on Linux" in post(p.email, "New sign-in")["text"]
    setup = p.call("POST", "/auth/mfa/setup", json={"password": p.password}).json()
    p.call("POST", "/auth/mfa/enable", json={"code": totp.code_at(setup["secret"], int(time.time()) // 30)})
    on = post(p.email, "Two-step sign-in is on")
    assert setup["secret"] not in on["text"] + on["html"]


def test_keys_owners_invitations_and_support(client, org, person, post, monkeypatch):
    owner, admin = org["owner"], org["admin"]
    key = owner.call("POST", "/org/api-keys", json={"name": "Build server"}).json()["api_key"]
    m = post(owner.email, "A new API key for Acme")
    assert "Build server" in m["text"] and key not in m["text"] + m["html"]
    guest = person("guest")
    owner.call("POST", "/org/invite", json={"email": guest.email, "role": "viewer"})
    assert "invited you to join Acme as viewer" in post(guest.email, "Join Acme")["text"]
    staff = person("helper")
    monkeypatch.setenv("PLATFORM_ADMIN_EMAILS", staff.email), monkeypatch.setenv("SUPPORT_EMAIL", "desk@example.com")
    from core.migrations import LOCKED_HASH
    with api.system_cursor() as cur:
        cur.execute("UPDATE users SET mfa_password_hash = hashed_password, hashed_password = %s, totp_enabled_at = NOW() WHERE id = %s", (LOCKED_HASH, staff.id))
    ticket = guest.call("POST", "/support", json={"subject": "Help", "category": "question", "body": "private question"}).json()["id"]
    assert "private question" not in post("desk@example.com", "New support request")["text"]
    staff.call("POST", f"/admin/support/{ticket}/messages", json={"body": "private answer"})
    assert "private answer" not in post(guest.email, "Answer to your request: Help")["text"]
    owner.call("POST", "/org/transfer", json={"email": admin.email})
    assert post(owner.email, "has a new owner") and post(admin.email, "has a new owner")


def test_an_untrusted_mail_server_gets_nothing(server, post, monkeypatch):
    assert mailer.send("a@example.com", "Trusted", ["x"]) is True
    monkeypatch.delenv("SSL_CERT_FILE")                              # its certificate is now unknown
    assert mailer.send("a@example.com", "Untrusted", ["x"]) is False
    monkeypatch.setenv("SSL_CERT_FILE", server.cert), monkeypatch.setenv("SMTP_PASSWORD", "wrong")
    assert mailer.send("a@example.com", "Wrong password", ["x"]) is False
    assert [m["subject"] for m in server.mail if m["to"] == ["a@example.com"]] == ["Trusted"]
    assert mailer.send("a@example.com\r\nBcc: b@example.com", "x", ["x"]) is False


def test_links_lead_back_to_the_same_site_but_only_to_ours(client, person, post, server, monkeypatch):
    monkeypatch.setattr(brand, "SITES", ["https://new.example", brand.SITE])
    p = person("moving")
    for origin, wanted in (("https://new.example", "https://new.example"), ("https://evil.example", brand.SITE)):
        server.mail.clear()
        client.post("/auth/forgot-password", json={"email": p.email}, headers={"Origin": origin})
        assert f"{wanted}/reset-password#token=" in post(p.email, "Choose a new password")["text"]


def test_the_risk_report_by_mail(client, org, post, server):
    from services import risk
    from tests.test_security import make_zip, upload
    viewer, owner = org["viewer"], org["owner"]
    upload(client, make_zip({"a.py": "import hashlib\nhashlib.md5(b'x')\n"}), headers=org["member"].headers)
    assert viewer.call("GET", "/risk-report").json()["mail"] == {"possible": True, "every": "never"}
    assert viewer.call("POST", "/risk-report/mail", json={"every": "hour"}).status_code == 422
    assert viewer.call("POST", "/risk-report/mail", json={"every": "week"}).status_code == 200 and owner.call("POST", "/risk-report/mail", json={"every": "month"}).status_code == 200
    server.mail.clear()
    assert risk.send_due() == 0 and not server.mail                  # the first one comes after a week

    def due():
        with api.system_cursor() as cur:
            cur.execute("UPDATE report_mails SET next_at = NOW() - INTERVAL '1 minute' WHERE org_id = (SELECT id FROM organizations WHERE owner_id = %s)", (owner.id,))
    due()
    assert risk.send_due() == 2 and risk.send_due() == 0
    text = post(viewer.email, "Risk report for Acme")["text"]
    assert "To fix now: 1. To replace by the end of 2030: 0." in text and "/app/report" in text
    # Someone who left gets nothing more
    assert owner.call("DELETE", f"/org/member/{viewer.email}").status_code == 200
    due(), server.mail.clear()
    risk.send_due()
    assert [m["to"] for m in server.mail] == [[owner.email]]
    assert owner.call("POST", "/risk-report/mail", json={"every": "never"}).status_code == 200
    due(), server.mail.clear()
    assert risk.send_due() == 0 and not server.mail
