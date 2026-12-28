"""Every GitHub-backed endpoint, with GitHub's HTTP API replaced by a local stand-in."""

import pytest
import requests

import api
from tests.test_security import make_zip

FILES = {"acme-app-abc123/src/keys.py": "key = RSA.generate(3072)\n", "acme-app-abc123/requirements.txt": "rsa==4.9\n"}
BODY = {"github_url": "https://github.com/acme/app", "github_token": "ghp_private"}


class Reply:
    def __init__(self, status=200, body=None, content=b""):
        self.status_code, self._body, self._content, self.headers = status, body or {}, content, {}
    def json(self): return self._body
    def iter_content(self, size): return (self._content[i:i + size] for i in range(0, len(self._content), size))
    def __enter__(self): return self
    def __exit__(self, *a): pass


@pytest.fixture
def github(monkeypatch):
    seen = []

    def get(url, headers, **kwargs):
        seen.append((url, headers.get("Authorization")))
        return Reply(content=make_zip(FILES))
    monkeypatch.setattr(api.requests, "get", get)
    return seen


@pytest.mark.parametrize("path,keys", [
    ("/scan-github", {"quantum_readiness_score", "findings", "scan_summary", "pqc_readiness", "repo", "meta"}),
    ("/scan-dependencies", {"dependency_scan", "code_findings", "quantum_readiness_score", "dependency_penalty"}),
    ("/check-agility", {"agility_score", "findings", "repo"}),
    ("/unified-risk", {"unified_risk", "scanner_result", "agility_result", "finding_summary", "tls_error"}),
    ("/export-cbom", {"bomFormat", "components", "vulnerabilities"}),
])
def test_endpoints(client, github, path, keys):
    r = client.post(path, json=BODY)
    assert r.status_code == 200, r.text
    assert keys <= set(r.json()) and "ghp_private" not in r.text and "acme-app-abc123" not in r.text
    assert github == [("https://api.github.com/repos/acme/app/zipball", "token ghp_private")]


def test_public_repos_do_not_use_the_rate_limited_api(client, github):
    assert client.post("/scan-github", json={"github_url": BODY["github_url"]}).status_code == 200
    assert github == [("https://codeload.github.com/acme/app/zip/HEAD", None)]


def test_github_rate_limit_is_explained(client, monkeypatch):
    monkeypatch.setattr(api.requests, "get", lambda *a, **k: Reply(429))
    r = client.post("/scan-github", json=BODY)
    assert r.status_code == 429 and "GitHub is limiting" in r.json()["detail"]


def test_dependency_and_code_are_both_found(client, github):
    r = client.post("/scan-dependencies", json=BODY).json()
    assert r["dependency_scan"]["vulnerable_count"] == 1 and r["code_findings"][0]["file"] == "src/keys.py"


def test_unified_risk_reports_a_blocked_domain(client, github):
    r = client.post("/unified-risk", json={**BODY, "domain": "169.254.169.254"})
    assert r.status_code == 200 and r.json()["tls_result"] is None and r.json()["tls_error"]


def test_badge_is_cached(client, github):
    assert client.get("/badge/acme/app").text == client.get("/badge/acme/app").text
    assert len(github) == 1


def test_download_failures_are_explained(client, monkeypatch):
    monkeypatch.setattr(api.requests, "get", lambda *a, **k: Reply(404))
    assert client.post("/scan-github", json=BODY).status_code == 400
    def down(*a, **k): raise requests.ConnectionError("proxy.internal refused")
    monkeypatch.setattr(api.requests, "get", down)
    r = client.post("/scan-github", json=BODY)
    assert r.status_code == 424 and "proxy.internal" not in r.text


def test_oversized_download_is_stopped(client, github, monkeypatch):
    monkeypatch.setattr(api, "MAX_REPO_ZIP", 10)
    assert client.post("/scan-github", json=BODY).status_code == 400
