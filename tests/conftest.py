"""Test setup. Database tests need TEST_DATABASE_URL; CI fails if they are skipped."""

import os
import time
import uuid

import pytest

collect_ignore = ["test_vulnerable.py"]      # a sample for the scanner, not a test

TEST_DB = os.getenv("TEST_DATABASE_URL", "")
os.environ.update(JWT_SECRET_KEY="test-only-" + "x" * 40, DATABASE_URL=TEST_DB, ENVIRONMENT="test",
                  QUOTA_ANONYMOUS="1000", QUOTA_FREE="1000", STRIPE_WEBHOOK_SECRET="whsec_test_only",
                  STRIPE_SECRET_KEY="sk_test_only", TRUSTED_PROXY_HOPS="0")
for name in ("API_KEY", "LOCAL_SCAN_ROOT", "FIREBASE_ADMIN_SDK_JSON", "FIREBASE_PROJECT_ID"):
    os.environ.pop(name, None)

from fastapi.testclient import TestClient  # noqa: E402

import api  # noqa: E402

needs_db = pytest.mark.skipif(not TEST_DB, reason="TEST_DATABASE_URL not set")


@pytest.fixture(scope="session")
def client():
    with TestClient(api.app, raise_server_exceptions=False) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def fresh_limits():
    api.limiter.reset()
    api._badge_cache.clear()


class Person:
    def __init__(self, client, name="user", verified=True):
        self.client, self.email = client, f"{name}-{uuid.uuid4().hex[:8]}@example.com"
        self.password = "correct horse battery"
        body = client.post("/auth/register", json={"email": self.email, "password": self.password}).json()
        self.token, self.id = body["access_token"], body["user"]["id"]
        if verified and TEST_DB:
            with api.db_cursor() as cur:
                cur.execute("UPDATE users SET email_verified_at = NOW() WHERE id = %s", (self.id,))
        api.limiter.reset()

    @property
    def headers(self):
        return {"Authorization": f"Bearer {self.token}"}

    def call(self, method, path, **kwargs):
        return self.client.request(method, path, headers=self.headers, **kwargs)


@pytest.fixture
def person(client):
    return lambda name="user", verified=True: Person(client, name, verified)


@pytest.fixture
def org(client, person):
    """An organisation with one member in every role."""
    people = {"owner": person("owner")}
    assert people["owner"].call("POST", "/org/create", json={"name": "Acme"}).status_code == 200
    for role in ("admin", "member", "auditor", "viewer"):
        people[role] = person(role)
        invite = people["owner"].call("POST", "/org/invite", json={"email": people[role].email, "role": role}).json()
        answer = people[role].call("POST", f"/org/invitations/{invite['invitation_id']}/accept")
        assert answer.status_code == 200, answer.text
        api.limiter.reset()
    return people


@pytest.fixture
def google(client, monkeypatch):
    """A stand-in for Firebase, which checks Google's tokens. `subject` is the Google account."""
    claims = {}

    class Fake:
        @staticmethod
        def verify_id_token(token, check_revoked=False):
            if token != "good":
                raise ValueError
            return claims
    monkeypatch.setattr(api, "_firebase_auth", True)
    monkeypatch.setattr(api, "fb_auth", Fake)

    def sign_in(email, verified=True, token="good", subject=None, provider="google.com", age=5, path="/auth/google", call=client.request, **more):
        claims.clear()
        claims.update(uid="g1", email=email, email_verified=verified, name="G User", auth_time=time.time() - age,
                      firebase={"sign_in_provider": provider, "identities": {"google.com": [subject or f"google-{email}"]}})
        return call("POST", path, json={"id_token": token, **more})
    return sign_in
