"""Connections to Splunk, Sentinel, Jira, ServiceNow, GitHub and webhooks, against local stand-ins that check what
arrives the way the real products document it. None of the real products was used."""

import base64
import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import api
from core import fetch
from services import integrations
from tests.conftest import needs_db
from tests.test_collectors import Box, scan, tls

pytestmark = needs_db


@pytest.fixture
def world(monkeypatch):
    """One server that plays all of them and keeps what it received."""
    seen, state = [], {"down": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            seen.append((self.path, dict(self.headers), body))
            code, out = 200, {}
            if state["down"]:
                code = 503
            elif self.path == "/services/collector/event":
                code = 200 if self.headers["Authorization"] == "Splunk tok" and all(json.loads(line)["event"] for line in body.replace('}{"time"', '}\n{"time"').split("\n")) else 401
            elif self.path == "/tenant-1/oauth2/v2.0/token":
                out, code = {"access_token": "azure-token"}, 200 if "client_secret=s3" in body and "monitor.azure.com" in body else 401
            elif self.path.startswith("/dataCollectionRules/dcr-1/streams/Custom-QG_CL"):
                code = 204 if self.headers["Authorization"] == "Bearer azure-token" and isinstance(json.loads(body), list) else 403
            elif self.path == "/rest/api/3/issue":
                good = base64.b64decode(self.headers["Authorization"][6:]) == b"me@acme.example:jt" and json.loads(body)["fields"]["description"]["type"] == "doc"
                out, code = {"key": "SEC-7"}, 201 if good else 401
            elif self.path == "/api/now/table/incident":
                out, code = {"result": {"sys_id": "abc123"}}, 201 if base64.b64decode(self.headers["Authorization"][6:]) == b"svc:pw" else 401
            elif self.path == "/repos/acme/ops/issues":
                out, code = {"html_url": "https://github.com/acme/ops/issues/3"}, 201 if self.headers["Authorization"] == "Bearer gh" else 401
            text = b"" if code == 204 else json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(fetch, "LOCAL", True), monkeypatch.setattr(integrations, "MICROSOFT", base), monkeypatch.setattr(integrations, "GITHUB", base)
    with api.system_cursor() as cur:
        cur.execute("DELETE FROM integration_events")
    yield base, seen, state
    server.shutdown()


def settings(base):
    return {"splunk": ({"url": base, "index": "security"}, "tok"), "sentinel": ({"tenant": "tenant-1", "client": "app", "url": base, "rule": "dcr-1", "stream": "Custom-QG_CL"}, "s3"), "webhook": ({"url": base + "/hook"}, "shared"),
            "jira": ({"url": base, "email": "me@acme.example", "project": "SEC", "type": "Task"}, "jt"), "servicenow": ({"url": base, "user": "svc"}, "pw"), "github": ({"repository": "acme/ops"}, "gh")}


def found(org, client):
    box = Box(client, org["admin"])
    box.enroll(), box.poll(), scan(org["admin"], box)
    assert box.post("/collector/results", {"job": box.poll().json()["job"]["id"], "items": [tls()], "end": "done"}).status_code == 200
    return box


def test_every_kind_accepts_a_test_and_refuses_a_wrong_token(org, world):
    base, seen, _ = world
    for kind, (fields, secret) in settings(base).items():
        assert org["member"].call("POST", f"/integrations/{kind}", json={"settings": fields, "secret": secret}).status_code == 403
        assert org["admin"].call("POST", f"/integrations/{kind}", json={"settings": fields, "secret": secret}).status_code == 200, kind
        r = org["admin"].call("POST", f"/integrations/{kind}/test")
        assert r.status_code == 200, (kind, r.text)
        api.limiter.reset()
        if kind != "webhook":
            org["admin"].call("POST", f"/integrations/{kind}", json={"settings": fields, "secret": "wrong"})
            r = org["admin"].call("POST", f"/integrations/{kind}/test")
            assert r.status_code == 424 and "credentials" in r.json()["detail"], kind
    shown = org["admin"].call("GET", "/integrations").text
    assert "tok" not in shown.replace("token", "") and "wrong" not in shown and "s3" not in shown


def test_new_findings_arrive_once_signed_and_survive_an_outage(client, org, world):
    base, seen, state = world
    for kind in ("splunk", "sentinel", "webhook"):
        fields, secret = settings(base)[kind]
        org["admin"].call("POST", f"/integrations/{kind}", json={"settings": fields, "secret": secret})
    state["down"] = True
    box = found(org, client)
    assert {i["waiting"] for i in org["admin"].call("GET", "/integrations").json()["integrations"]} == {3} and all(i["last_error"] for i in org["admin"].call("GET", "/integrations").json()["integrations"])
    state["down"] = False
    seen.clear()
    assert integrations.deliver() == 0                                         # it waits before it tries again
    with api.system_cursor() as cur:
        cur.execute("UPDATE integration_events SET next_at = NOW()")
    assert integrations.deliver() == 9
    path, head, body = next(s for s in seen if s[0] == "/hook")
    assert head["X-QuantumGuard-Signature"] == "sha256=" + hmac.new(b"shared", f"{head['X-QuantumGuard-Time']}.{body}".encode(), hashlib.sha256).hexdigest()
    assert {e["rule"] for e in json.loads(body)["events"]} == {"tls_old", "tls_broken_cipher", "tls_no_13"}
    seen.clear()
    scan(org["admin"], box)
    box.post("/collector/results", {"job": box.poll().json()["job"]["id"], "items": [tls()], "end": "done"})
    assert not seen                                                            # known findings are not repeated


def test_tickets_only_when_asked(client, org, world):
    base, seen, _ = world
    for kind in ("jira", "servicenow", "github"):
        fields, secret = settings(base)[kind]
        org["admin"].call("POST", f"/integrations/{kind}", json={"settings": fields, "secret": secret})
    found(org, client)
    assert not seen
    assert org["viewer"].call("POST", "/estate/work/tls_old/ticket/jira").status_code == 403
    assert org["admin"].call("POST", "/estate/work/tls_old/ticket/jira").json()["url"] == base + "/browse/SEC-7"
    assert org["admin"].call("POST", "/estate/work/tls_old/ticket/github").status_code == 409                  # one ticket is enough
    assert org["admin"].call("POST", "/estate/work/tls_no_13/ticket/github").json()["url"].endswith("/issues/3")
    assert "abc123" in org["admin"].call("POST", "/estate/work/tls_broken_cipher/ticket/servicenow").json()["url"]
    assert org["admin"].call("POST", "/estate/work/key_exposed/ticket/jira").status_code == 409
    assert "10.0.0.5:443" in seen[0][2] and next(g for g in org["viewer"].call("GET", "/estate").json()["work"] if g["rule"] == "tls_old")["task"]["ticket_url"]


def test_a_stored_token_never_goes_to_a_new_address(org, world, monkeypatch):
    base, *_ = world
    fields, secret = settings(base)["splunk"]
    org["admin"].call("POST", "/integrations/splunk", json={"settings": fields, "secret": secret})
    assert org["admin"].call("POST", "/integrations/splunk", json={"settings": {**fields, "index": "other"}}).status_code == 200
    assert org["admin"].call("POST", "/integrations/splunk", json={"settings": {**fields, "url": "http://127.0.0.1:1"}}).status_code == 400
    monkeypatch.setattr(fetch, "LOCAL", False)
    assert org["admin"].call("POST", "/integrations/webhook", json={"settings": {"url": "http://example.com"}, "secret": "x"}).status_code == 400
    for inside in ("https://169.254.169.254/x", "https://localhost/x", "https://10.0.0.1/x"):
        org["admin"].call("POST", "/integrations/webhook", json={"settings": {"url": inside}, "secret": "x"})
        assert org["admin"].call("POST", "/integrations/webhook/test").status_code == 424, inside
        api.limiter.reset()
