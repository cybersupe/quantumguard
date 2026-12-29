"""Company sign-in against a server that speaks the real protocol, with the attacks we know of."""

from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

import api
from core import fetch
from core.netguard import BlockedTarget
from services import sso
from tests.company import Company
from tests.conftest import needs_db

pytestmark = needs_db
WEB = {"X-QG-Client": "web", "Origin": "https://quantumguard.site"}
OTHER = "someone.example"


@pytest.fixture
def company(monkeypatch):
    monkeypatch.setattr(fetch, "LOCAL", True)
    sso._cache.clear()
    c = Company()
    yield c
    c.server.shutdown()


@pytest.fixture
def corp(client, org, company, monkeypatch):
    """The organization is connected and its domain is proven. Members keep their example.com addresses."""
    owner, records = org["owner"], {}
    monkeypatch.setattr(sso, "_dns_txt", lambda name: records.get(name, []))
    with api.system_cursor() as cur:
        cur.execute("DELETE FROM sso_domains"), cur.execute("DELETE FROM users WHERE email LIKE '%%@corp.example'")
    r = owner.call("POST", "/org/sso", json={"issuer": company.issuer, "client_id": company.client, "client_secret": company.secret, "default_role": "member"})
    assert r.status_code == 200, r.text
    for name in ("corp.example", "example.com"):
        owner.call("POST", "/org/sso/domains", json={"domain": name})
    for d in owner.call("GET", "/org/sso").json()["domains"]:
        assert owner.call("POST", f"/org/sso/domains/{d['id']}/verify").status_code == 409          # no record yet
        records[f"_quantumguard-sso.{d['domain']}"] = [d["token"]]
        assert owner.call("POST", f"/org/sso/domains/{d['id']}/verify").status_code == 200
    assert owner.call("PATCH", "/org/sso", json={"enabled": True}).status_code == 200
    api.limiter.reset()
    org["id"] = owner.call("GET", "/org/me").json()["org"]["id"]
    return org


def browser():
    return TestClient(api.app, raise_server_exceptions=False, follow_redirects=False)


def begin(b, email="ann@corp.example", **more):
    r = b.post("/auth/sso/start", json={"email": email, **more}, headers=WEB)
    assert r.status_code == 200, r.text
    return r.json()["url"]


def finish(b, back):
    r = b.get("/auth/sso/callback?" + urlsplit(back).query)
    assert r.status_code == 303
    return {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}


def whole(b, company, **more):
    return finish(b, company.approve(begin(b, **more)))


def me(b):
    r = b.get("/auth/me", headers=WEB)
    return r.json() if r.status_code == 200 else None


@pytest.mark.parametrize("basic", [False, True])
def test_a_new_colleague_gets_in_with_the_chosen_role(corp, company, basic):
    company.basic = basic
    sso._cache.clear()
    b = browser()
    assert whole(b, company, next="/app/plan") == {"sso": "done", "next": "/app/plan"}
    person = me(b)
    assert (person["email"], person["email_verified"], person["password_set"], person["signed_in_with"], person["org"]["role"]) == ("ann@corp.example", True, False, "sso", "member")
    assert whole(browser(), company)["sso"] == "done"                # and again, as the same person
    with api.system_cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM users WHERE email = 'ann@corp.example'")
        assert cur.fetchone()["n"] == 1


def test_the_answer_works_once_and_only_in_the_browser_that_asked(corp, company):
    ann, eve = browser(), browser()
    back = company.approve(begin(ann))
    assert finish(eve, back)["why"] == "expired" and me(eve) is None
    assert finish(ann, back)["why"] == "expired"                    # used up by the attempt
    back = company.approve(begin(ann))
    assert finish(ann, back)["sso"] == "done" and finish(ann, back)["why"] == "expired"
    # Mallory cannot make Ann sign in as Mallory: the state belongs to Mallory's browser
    assert finish(browser(), company.approve(begin(eve)))["why"] == "expired"


@pytest.mark.parametrize("change,tamper", [({"nonce": "other"}, None), ({"aud": "another-app"}, None), ({"iss": "https://evil.example"}, None), ({"exp": 1}, None), ({"sub": None}, None),
                                           ({"aud": ["qg-client", "x"]}, None), ({}, "none"), ({}, "secret"), ({}, "key")])
def test_forged_or_foreign_tokens_are_refused(corp, company, change, tamper):
    company.change, company.tamper = change, tamper
    b = browser()
    assert whole(b, company)["why"] == "token" and me(b) is None


@pytest.mark.parametrize("claims", [{"email": f"ceo@{OTHER}"}, {"email": "ann@corp.example", "email_verified": False}, {"email": None}, {"email": "ann@corp.example.evil.example"}, {"email": "x@y@corp.example"}])
def test_only_addresses_under_a_proven_domain(corp, company, claims):
    company.change = claims
    assert whole(browser(), company)["why"] == "address"


def test_entra_names_the_person_elsewhere(corp, company):
    company.change = {"email": None, "email_verified": None, "preferred_username": "Ann@Corp.example"}
    b = browser()
    assert whole(b, company)["sso"] == "done" and me(b)["email"] == "ann@corp.example"


def test_an_existing_account_must_be_proven_once(corp, company):
    member = corp["member"]
    company.person = {"sub": "emp-7", "email": member.email, "email_verified": True, "name": "M"}
    b = browser()
    assert whole(b, company, email=member.email)["sso"] == "link" and me(b) is None        # the company alone does not open it
    assert b.post("/auth/sso/link", headers=WEB).status_code == 401
    b.post("/auth/login", json={"email": member.email, "password": member.password}, headers=WEB)
    assert b.post("/auth/sso/link", headers=WEB).status_code == 200
    again = browser()
    assert whole(again, company, email=member.email)["sso"] == "done" and me(again)["id"] == member.id


def test_the_ticket_cannot_link_somebody_elses_account(corp, company, person):
    member = corp["member"]
    company.person = {"sub": "emp-8", "email": member.email, "email_verified": True, "name": "M"}
    b, other = browser(), corp["viewer"]
    whole(b, company, email=member.email)
    b.post("/auth/login", json={"email": other.email, "password": other.password}, headers=WEB)
    assert b.post("/auth/sso/link", headers=WEB).status_code == 409


def test_people_outside_the_organization_are_not_pulled_in(corp, company, person):
    stranger = person("stranger")                 # has an account at a proven domain, but is not a member
    company.person = {"sub": "emp-9", "email": stranger.email, "email_verified": True, "name": "S"}
    assert whole(browser(), company, email=stranger.email)["why"] == "invite"
    # Someone removed from the organization does not come back through the company either
    company.person = {"sub": "emp-1", "email": "ann@corp.example", "email_verified": True, "name": "Ann"}
    assert whole(browser(), company)["sso"] == "done"
    assert corp["owner"].call("DELETE", "/org/member/ann@corp.example").status_code == 200
    assert whole(browser(), company)["why"] == "invite"


def test_only_the_owner_and_never_the_secret(corp, company):
    for who in ("admin", "member", "auditor", "viewer"):
        assert corp[who].call("GET", "/org/sso").status_code == 403 and corp[who].call("PATCH", "/org/sso", json={"enabled": False}).status_code == 403
    text = corp["owner"].call("GET", "/org/sso").text
    assert company.secret not in text and '"has_secret":true' in text
    with api.system_cursor() as cur:
        cur.execute("SELECT client_secret FROM sso_connections WHERE org_id = %s", (corp["id"],))
        assert company.secret not in cur.fetchone()["client_secret"]
    # A saved secret is never sent to a new server
    other = Company()
    r = corp["owner"].call("POST", "/org/sso", json={"issuer": other.issuer, "client_id": "x"})
    other.server.shutdown()
    assert r.status_code == 400 and "secret" in r.json()["detail"]


def test_a_domain_belongs_to_one_organization(corp, client, person, monkeypatch):
    rival = person("rival")
    rival.call("POST", "/org/create", json={"name": "Rival"})
    rival.call("POST", "/org/sso/domains", json={"domain": "corp.example"})
    d = rival.call("GET", "/org/sso").json()["domains"][0]
    monkeypatch.setattr(sso, "_dns_txt", lambda name: [d["token"]])
    assert rival.call("POST", f"/org/sso/domains/{d['id']}/verify").status_code == 409
    theirs = corp["owner"].call("GET", "/org/sso").json()["domains"][0]["id"]
    assert rival.call("DELETE", f"/org/sso/domains/{theirs}").status_code == 200          # says so, but touches nothing of theirs
    assert len(corp["owner"].call("GET", "/org/sso").json()["domains"]) == 2


def test_required_sign_in(corp, company):
    owner, member = corp["owner"], corp["member"]
    assert owner.call("PATCH", "/org/sso", json={"required": True}).status_code == 409          # nobody has tried it yet
    assert whole(browser(), company)["sso"] == "done"
    assert owner.call("PATCH", "/org/sso", json={"required": True}).status_code == 200
    assert member.call("GET", "/auth/me").status_code == 401 and owner.call("GET", "/auth/me").status_code == 200       # old sign-ins end, the owner's stays
    login = lambda c, p: c.post("/auth/login", json={"email": p.email, "password": p.password}, headers=WEB)  # noqa: E731
    r = login(browser(), member)
    assert r.status_code == 403 and "company" in r.json()["detail"]
    assert login(browser(), owner).status_code == 200                                          # the way back in if the company's server fails
    assert browser().post("/auth/register", json={"email": "new@corp.example", "password": "correct horse battery"}, headers=WEB).status_code == 403
    # Linking an existing account still works, in the browser that came back from the company
    company.person = {"sub": "emp-7", "email": member.email, "email_verified": True, "name": "M"}
    b = browser()
    assert whole(b, company, email=member.email)["sso"] == "link"
    assert login(b, member).status_code == 200 and b.post("/auth/sso/link", headers=WEB).status_code == 200
    assert owner.call("PATCH", "/org/sso", json={"enabled": False}).status_code == 200 and login(browser(), member).status_code == 200


def test_sensitive_steps_need_a_recent_company_sign_in(corp, company):
    company.change = {"auth_time": 1_700_000_000}           # let through on an old sign-in
    b = browser()
    whole(b, company)
    r = b.get("/auth/export", headers=WEB)
    assert r.status_code == 403 and r.json()["reauth"]
    url = begin(b, again=True)
    assert "prompt=login" in url and "max_age=0" in url
    assert finish(b, company.approve(url))["why"] == "again"                 # the company did not really ask
    company.change = {}
    assert whole(b, company, again=True)["sso"] == "done" and b.get("/auth/export", headers=WEB).status_code == 200


def test_new_keys_wrong_secret_and_a_server_that_is_down(corp, company):
    assert whole(browser(), company)["sso"] == "done"
    company.new_key("k2")
    assert whole(browser(), company)["sso"] == "done"
    company.secret = "changed"
    assert whole(browser(), company)["why"] == "server"
    b = browser()
    back = begin(b)
    state = parse_qs(urlsplit(back).query)["state"][0]
    assert finish(b, f"x?state={state}&error=access_denied")["why"] == "cancelled"
    company.server.shutdown(), company.server.server_close(), sso._cache.clear()
    assert browser().post("/auth/sso/start", json={"email": "ann@corp.example"}, headers=WEB).status_code == 502


def test_after_sign_in_people_land_only_on_our_own_pages(corp, company):
    for bad in ("https://evil.example", "//evil.example", "/\\evil.example", "/sign-in"):
        assert whole(browser(), company, next=bad)["next"] == "/app"
    b = browser()
    url = b.post("/auth/sso/start", json={"email": "ann@corp.example"}, headers={**WEB, "Origin": "https://evil.example"}).json()["url"]
    r = b.get("/auth/sso/callback?" + urlsplit(company.approve(url)).query)
    assert r.headers["location"].startswith("https://quantumguard.site/")


@pytest.mark.parametrize("url", ["http://corp.example/x", "https://127.0.0.1/x", "https://localhost/x", "https://corp.example:8443/x", "https://user:pw@corp.example/x", "file:///etc/passwd", "https://169.254.169.254/latest"])
def test_the_server_address_cannot_point_inside(url, monkeypatch):
    monkeypatch.setattr(fetch, "LOCAL", False)
    with pytest.raises((BlockedTarget, fetch.FetchError)):
        fetch.ask_json(url)


def test_a_name_that_leads_inside_is_refused(monkeypatch):
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 443))])
    with pytest.raises(BlockedTarget):
        fetch.ask_json("https://sso.corp.example/.well-known/openid-configuration")
