"""Enterprise Collectors: the connection, the limits, the emergency stop, and real programs against a real lab."""

import base64
import datetime
import hashlib
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

import api
from core import cryptorules
from services import collectors
from tests.conftest import needs_db

pytestmark = needs_db
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "lab"))
GO = shutil.which("go")
needs_go = pytest.mark.skipif(not GO, reason="Go is not installed")


class Box:
    """A collector written for the tests, so that it can also misbehave."""

    def __init__(self, client, person, name="Berlin"):
        self.client, self.key = client, ec.generate_private_key(ec.SECP256R1())
        made = person.call("POST", "/collectors", json={"name": name}).json()
        self.id, self.code = made["id"], made["code"]

    def csr(self, key=None):
        key = key or self.key
        return x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "../../admin")])).sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

    def enroll(self):
        r = self.client.post("/collector/enroll", json={"code": self.code, "csr": self.csr(), "host": "srv1"})
        if r.status_code == 200:
            self.certificate = r.json()["certificate"]
        return r

    def post(self, path, body, key=None, when=None, nonce=None, sent=None, headers=None, collector_id=None):
        text, when, nonce, me = json.dumps(body).encode(), str(int(when or time.time())), nonce or secrets.token_hex(16), collector_id or self.id
        message = "\n".join(["quantumguard-collector-v1", me, "POST", path, when, nonce, hashlib.sha256(text).hexdigest()]).encode()
        signature = base64.b64encode((key or self.key).sign(message, ec.ECDSA(hashes.SHA256()))).decode()
        return self.client.post(path, content=sent if sent is not None else text, headers={"Content-Type": "application/json", "X-QG-Collector": me, "X-QG-Time": when, "X-QG-Nonce": nonce, "X-QG-Signature": signature, **(headers or {})})

    def poll(self, networks=("10.0.0.0/24",), **more):
        return self.post("/collector/poll", {"networks": list(networks), "computer": True, "clouds": ["aws"], **more})


@pytest.fixture
def box(client, org):
    b = Box(client, org["admin"])
    assert b.enroll().status_code == 200 and b.poll().status_code == 200
    return b


def scan(person, box, **more):
    return person.call("POST", f"/collectors/{box.id}/scans", json={"kind": "network", "networks": ["10.0.0.0/24"], "authorized": True, **more})


def tls(place="10.0.0.5", **data):
    return {"kind": "tls", "place": place, "key": "443", "data": {"port": 443, "versions": ["TLS 1.2", "TLS 1.0"], "weak": ["3des"], "post_quantum": "no", **data}}


def certificate(days, place="10.0.0.5", **data):
    end = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + days * 86400))
    mark = hashlib.sha256(f"{days}{place}".encode()).hexdigest()
    return {"kind": "certificate", "place": place, "key": f"{mark}@{place}:443", "data": {"sha256": mark, "where": f"{place}:443", "subject": f"CN={place}", "not_after": end, "key": "RSA", "bits": 2048, "signature": "SHA256-RSA", "ca": False, **data}}


# ── The connection ───────────────────────────────────────────

def test_a_code_works_once_and_only_admins_make_them(client, org):
    assert org["member"].call("POST", "/collectors", json={"name": "Mine"}).status_code == 403
    b = Box(client, org["owner"])
    assert client.post("/collector/enroll", json={"code": "qgc-wrong", "csr": b.csr()}).status_code == 401
    assert client.post("/collector/enroll", json={"code": b.code, "csr": "nonsense"}).status_code == 400       # a mistake does not use up the code
    assert b.enroll().status_code == 200 and b.enroll().status_code == 401
    cert = x509.load_pem_x509_certificate(b.certificate.encode())
    assert cert.subject.rfc4514_string() == f"CN={b.id}"                                                        # not the name it asked for
    ca = x509.load_pem_x509_certificate(client.get("/collector/ca").text.encode())
    cert.verify_directly_issued_by(ca)
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    with api.system_cursor() as cur:
        cur.execute("SELECT * FROM collectors WHERE id = %s", (b.id,))
        stored = json.dumps(dict(cur.fetchone()), default=str)
        cur.execute("SELECT sealed_key FROM collector_authority")
        assert "PRIVATE" not in cur.fetchone()["sealed_key"]
    assert b.code not in stored and "PRIVATE" not in stored


def test_old_codes_and_other_keys_are_refused(client, org):
    b = Box(client, org["owner"])
    with api.system_cursor() as cur:
        cur.execute("UPDATE collectors SET code_expires = NOW() - INTERVAL '1 second' WHERE id = %s", (b.id,))
    assert b.enroll().status_code == 401
    from cryptography.hazmat.primitives.asymmetric import rsa
    c = Box(client, org["owner"], "Other")
    assert client.post("/collector/enroll", json={"code": c.code, "csr": c.csr(rsa.generate_private_key(65537, 2048))}).status_code == 400


def test_nobody_can_forge_change_or_repeat_a_request(client, org, box):
    good = {"networks": []}
    assert box.post("/collector/poll", good, key=ec.generate_private_key(ec.SECP256R1())).status_code == 401
    assert box.post("/collector/poll", good, sent=b'{"stopped": true}').status_code == 401                      # body changed on the way
    assert box.post("/collector/poll", good, when=time.time() - 400).status_code == 401
    assert box.post("/collector/poll", good, collector_id=str(uuid.uuid4())).status_code == 401
    nonce = secrets.token_hex(16)
    assert box.post("/collector/poll", good, nonce=nonce).status_code == 200 and box.post("/collector/poll", good, nonce=nonce).status_code == 401
    assert client.post("/collector/poll", json=good).status_code == 401 and org["owner"].call("POST", "/collector/poll", json=good).status_code == 401
    # Its signature opens nothing else, and it cannot claim that a gateway vouched for it
    assert client.get("/estate", headers={"X-QG-Collector": box.id}).status_code == 401
    assert box.post("/collector/poll", good, headers={"X-QG-Gateway": "guess", "X-QG-Client-Cert": "x"}).status_code == 200
    assert org["owner"].call("GET", "/collectors").json()["collectors"][0]["mtls"] is False


def test_revoking_ends_it_for_good(client, org, box):
    assert scan(org["admin"], box).status_code == 201
    assert org["viewer"].call("POST", f"/collectors/{box.id}/revoke").status_code == 403
    assert org["admin"].call("DELETE", f"/collectors/{box.id}").status_code == 409
    assert org["admin"].call("POST", f"/collectors/{box.id}/revoke").status_code == 200
    r = box.poll()
    assert r.status_code == 401 and r.json()["revoked"] is True
    stranger = box.post("/collector/poll", {}, key=ec.generate_private_key(ec.SECP256R1()))
    assert stranger.status_code == 401 and stranger.json()["revoked"] is False
    assert scan(org["admin"], box).status_code == 409 and org["admin"].call("DELETE", f"/collectors/{box.id}").status_code == 200


def test_renewal_changes_the_key_and_the_old_one_ends(client, org, box):
    new = ec.generate_private_key(ec.SECP256R1())
    assert box.poll().json()["renew"] is False
    with api.system_cursor() as cur:
        cur.execute("UPDATE collectors SET cert_expires = NOW() + INTERVAL '5 days' WHERE id = %s", (box.id,))
    assert box.poll().json()["renew"] is True
    assert box.post("/collector/renew", {"csr": box.csr(new)}).status_code == 200
    assert box.post("/collector/poll", {}, key=new).status_code == 200 and box.poll().status_code == 200        # a day of overlap, if the answer got lost
    with api.system_cursor() as cur:
        cur.execute("UPDATE collectors SET old_until = NOW() - INTERVAL '1 second' WHERE id = %s", (box.id,))
    assert box.poll().status_code == 401
    with api.system_cursor() as cur:
        cur.execute("UPDATE collectors SET cert_expires = NOW() - INTERVAL '1 second' WHERE id = %s", (box.id,))
    assert "expired" in box.post("/collector/poll", {}, key=new).json()["detail"]


def test_changing_the_servers_key(client, org, box, monkeypatch):
    """The collector authority and integration tokens survive a change of JWT_SECRET_KEY, if it is done as documented."""
    from core import totp
    from cryptography.fernet import Fernet, InvalidToken, MultiFernet
    old, new = totp._box(), Fernet(Fernet.generate_key())
    with api.system_cursor() as cur:
        cur.execute("SELECT sealed_key FROM collector_authority")
        before = cur.fetchone()["sealed_key"]
    try:
        monkeypatch.setattr(totp, "_box", lambda: MultiFernet([new]))
        late = Box(client, org["owner"], "Late")
        assert late.enroll().status_code == 503 and box.poll().status_code == 200          # known collectors go on
        with api.system_cursor() as cur:
            cur.execute("UPDATE collector_authority SET sealed_key = %s", (new.encrypt(old.decrypt(before.encode())).decode(),))
        monkeypatch.setattr(totp, "_box", lambda: MultiFernet([new]))
        assert late.enroll().status_code == 200
        with pytest.raises(InvalidToken):
            old.decrypt(totp.seal("x").encode())
    finally:
        with api.system_cursor() as cur:
            cur.execute("UPDATE collector_authority SET sealed_key = %s", (before,))
    assert "collector_authority" in (ROOT / "ops/reseal_two_step.py").read_text()


def test_twenty_thousand_items(client, org, box):
    """A large network: the pages stay usable, and figures are right."""
    with api.system_cursor() as cur:
        cur.execute("""INSERT INTO crypto_items (org_id, collector_id, source, kind, place, key, port, data) SELECT c.org_id, c.id, 'network', 'tls', '10.' || n / 65536 || '.' || n / 256 %% 256 || '.' || n %% 256, '443', 443,
                       '{"port": 443, "versions": ["TLS 1.2", "TLS 1.0"], "weak": [], "post_quantum": "no", "no_clear_answer": []}' FROM collectors c, generate_series(1, 20000) n WHERE c.id = %s""", (box.id,))
    for path in ("/estate", "/estate/items", "/estate/evidence", "/estate/cbom"):
        started = time.time()
        r = org["viewer"].call("GET", path)
        assert r.status_code == 200
        print(f"{path} {time.time() - started:.2f}s {len(r.content) // 1024} KB")
        assert time.time() - started < 8, path
    assert org["viewer"].call("GET", "/estate").json()["figures"]["severity"]["HIGH"] == 20000
    org["admin"].call("POST", f"/collectors/{box.id}/revoke"), org["admin"].call("DELETE", f"/collectors/{box.id}")


# ── What may be scanned ──────────────────────────────────────

def test_only_private_allowed_and_authorized_networks(org, box):
    admin = org["admin"]
    assert org["member"].call("POST", f"/collectors/{box.id}/scans", json={"kind": "network", "networks": ["10.0.0.0/24"], "authorized": True}).status_code == 403
    assert scan(admin, box, authorized=False).status_code == 400
    for bad in (["8.8.8.0/24"], ["127.0.0.0/8"], ["169.254.169.254/32"], ["10.0.0.0/8"], ["0.0.0.0/0"], ["::1/128"], ["host"], [], ["224.0.0.0/24"]):
        assert scan(admin, box, networks=bad).status_code == 400, bad
    assert scan(admin, box, networks=["10.9.0.0/24"]).status_code == 409                                        # its own settings do not allow this one
    assert scan(admin, box, kind="cloud", provider="gcp").status_code == 409
    assert scan(admin, box, ports=[0]).status_code == 400
    assert scan(admin, box).status_code == 201
    log = json.dumps(org["auditor"].call("GET", "/org/audit-log").json())
    assert "10.0.0.0/24 once authorized" in log


def test_what_a_collector_sends_is_checked(org, box):
    scan(org["admin"], box)
    job = box.poll().json()["job"]["id"]
    send = lambda *items: box.post("/collector/results", {"job": job, "items": list(items)}).status_code  # noqa: E731
    assert send(tls("10.0.1.5")) == 422                                       # outside the scan
    assert send(tls("10.0.0.5", password="x")) == 422 and send({**tls(), "kind": "passwords"}) == 422
    assert send({"kind": "key_file", "place": "srv", "key": "k", "data": {"path": "/k"}}) == 422               # not something a network scan finds
    assert send(tls(software="x")) == 422 and send(tls(group="-----BEGIN PRIVATE KEY-----")) == 422 and send(tls(group="x" * 700)) == 422 and send(tls(port="443")) == 422
    assert box.post("/collector/results", {"job": str(uuid.uuid4()), "items": []}).status_code == 409
    assert org["viewer"].call("GET", "/estate/items").json()["total"] == 0
    assert send(tls()) == 200 and org["viewer"].call("GET", "/estate/items").json()["total"] == 1


def test_another_organization_sees_and_touches_nothing(client, org, box, person):
    scan(org["admin"], box)
    box.post("/collector/results", {"job": box.poll().json()["job"]["id"], "items": [tls()], "end": "done"})
    rival = person("rival")
    rival.call("POST", "/org/create", json={"name": "Rival"})
    other = Box(client, rival, "Theirs")
    other.enroll(), other.poll()
    assert rival.call("GET", "/estate/items").json()["total"] == 0 and rival.call("GET", "/collectors").json()["collectors"][0]["id"] == other.id
    for method, path, body in (("POST", f"/collectors/{box.id}/revoke", None), ("POST", f"/collectors/{box.id}/scans", {"kind": "network", "networks": ["10.0.0.0/24"], "authorized": True}), ("DELETE", f"/collectors/{box.id}", None)):
        assert rival.call(method, path, json=body).status_code == 404
    scan(org["admin"], box)
    job = box.poll().json()["job"]["id"]
    assert other.post("/collector/results", {"job": job, "items": [tls("10.0.0.9")]}).status_code == 409
    rival.call("POST", "/collectors/stop")
    assert box.poll(job=job).json()["stop"] is False and other.poll().json()["stop"] is True


# ── Stopping ─────────────────────────────────────────────────

def test_the_emergency_stop(org, box):
    scan(org["admin"], box), scan(org["admin"], box)
    job = box.poll().json()["job"]["id"]
    assert org["viewer"].call("POST", "/collectors/stop").status_code == 403 and org["member"].call("POST", "/collectors/stop").status_code == 200
    assert box.poll(job=job).json()["stop"] is True
    assert box.post("/collector/results", {"job": job, "items": [], "end": "stopped"}).status_code == 200
    assert box.poll().json() | {"wait": 0} == {"stop": True, "cancel": False, "job": None, "wait": 0, "renew": False}
    assert org["member"].call("POST", "/collectors/resume").status_code == 403 and org["owner"].call("POST", "/collectors/resume").status_code == 200
    assert box.poll(stopped=True).json()["job"] is None                       # someone stopped it on that computer
    assert box.poll().json()["job"]["id"] != job


def test_schedules_cancelling_and_restarts(org, box):
    made = scan(org["admin"], box, every="daily").json()["id"]
    job = box.poll().json()["job"]["id"]
    waiting = org["viewer"].call("GET", "/collectors").json()["waiting"]
    assert waiting[0]["id"] == made and datetime.datetime.fromisoformat(waiting[0]["next_at"]).timestamp() > time.time() + 80000
    assert box.poll().json()["job"] is None                                   # it just forgot to mention the scan: wait and see
    assert org["member"].call("DELETE", f"/collectors/scans/{made}").status_code == 200
    assert box.poll(job=job).json()["cancel"] is True
    with api.system_cursor() as cur:
        cur.execute("UPDATE collector_runs SET heard_at = NOW() - INTERVAL '2 minutes' WHERE id = %s", (job,))
    scan(org["admin"], box)
    assert box.poll().json()["job"]["id"] != job
    runs = {r["id"]: r for r in org["viewer"].call("GET", "/collectors").json()["runs"]}
    assert runs[job]["status"] == "failed" and "restarted" in runs[job]["error"]


# ── What people see ──────────────────────────────────────────

def test_findings_progress_alerts_and_things_that_went_away(org, box):
    def run(*items, end="done"):
        scan(org["admin"], box)
        job = box.poll().json()["job"]["id"]
        assert box.post("/collector/results", {"job": job, "items": list(items), "end": end}).status_code == 200
    run(tls(), tls("10.0.0.6"), certificate(-3), certificate(400, "10.0.0.6"))
    view = org["viewer"].call("GET", "/estate").json()
    old = next(g for g in view["work"] if g["rule"] == "tls_old")
    assert old["count"] == 2 and view["figures"]["expired"] == 1 and view["readiness"]["score"] == 0 and view["days"][-1]["score"] == 0
    assert any("serious" in n["title"] for n in org["viewer"].call("GET", "/notifications").json()["notifications"])
    assert org["viewer"].call("PATCH", "/estate/work/tls_old", json={"status": "in_progress"}).status_code == 403
    assert org["member"].call("PATCH", "/estate/work/tls_old", json={"status": "in_progress", "owner_email": org["member"].email, "due_on": "2027-01-31"}).status_code == 200
    assert org["member"].call("PATCH", "/estate/work/tls_no_pq", json={"status": "accepted", "accept_reason": "x", "accept_until": "2027-02-01"}).status_code == 403
    assert org["admin"].call("PATCH", "/estate/work/tls_no_13", json={"status": "accepted"}).status_code == 400
    # One server repaired, one switched off. A stopped scan proves nothing about what it did not reach
    run(tls("10.0.0.5", versions=["TLS 1.3", "TLS 1.2"], weak=[], post_quantum="negotiated"), end="stopped")
    assert org["viewer"].call("GET", "/estate").json()["figures"]["kinds"]["tls"] == 2
    run(tls("10.0.0.5", versions=["TLS 1.3", "TLS 1.2"], weak=[], post_quantum="negotiated"))
    view = org["viewer"].call("GET", "/estate").json()
    old = next(g for g in view["work"] if g["rule"] == "tls_old")
    assert (old["count"], old["most"], view["figures"]["kinds"], view["readiness"]["score"]) == (0, 2, {"tls": 1}, 100)
    assert view["progress"] == {"tasks": 1, "most": 2, "left": 0, "overdue": 0}
    assert org["viewer"].call("GET", "/estate/items?gone=true").json()["total"] == 3


def test_evidence_certificates_and_cbom(org, box):
    scan(org["admin"], box)
    box.post("/collector/results", {"job": box.poll().json()["job"]["id"], "items": [tls(), certificate(12), {"kind": "ssh", "place": "10.0.0.7", "key": "22", "data": {"port": 22, "software": "SSH-2.0-x", "key_exchange": ["curve25519-sha256"], "host_keys": ["ssh-ed25519"], "ciphers": [], "macs": []}}], "end": "done"})
    scan(org["admin"], box, kind="computer")
    box.post("/collector/results", {"job": box.poll().json()["job"]["id"], "items": [{"kind": "library", "place": "srv1", "key": "openssl", "data": {"name": "openssl", "version": "3.0.13"}}, {"kind": "key_file", "place": "srv1", "key": "/k", "data": {"path": "/k", "type": "PRIVATE KEY", "protected": False, "readable_by_all": True}}], "end": "done"})
    seen = org["auditor"].call("GET", "/estate/evidence").json()
    pci = next(s for s in seen["standards"] if s["id"] == "pci-4.2.1")
    assert pci["open"] and len(seen["runs"]) == 2 and seen["runs"][0]["authorized_name"]
    assert "compliant" not in json.dumps(seen).lower() and "certified" not in json.dumps(seen).lower()
    certs = org["viewer"].call("GET", "/estate/certificates").json()["certificates"]
    assert certs[0]["days"] in (11, 12) and certs[0]["findings"][0]["rule"] == "cert_soon"
    bom = org["viewer"].call("GET", "/estate/cbom").json()
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None and len(bom["components"]) == 5
    assert {v["id"] for v in bom["vulnerabilities"]} >= {"tls_old", "key_exposed"}


def test_silent_collectors_and_old_things(org, box):
    from services.assets import tidy
    with api.system_cursor() as cur:
        cur.execute("UPDATE collectors SET last_seen = NOW() - INTERVAL '2 days' WHERE id = %s", (box.id,))
    tidy(), tidy()
    assert sum("offline" in n["title"] for n in org["viewer"].call("GET", "/notifications").json()["notifications"]) == 1


def test_rules_without_false_alarms():
    f = lambda kind, **data: {x["rule"] for x in cryptorules.findings({"kind": kind, "data": data})}  # noqa: E731
    assert f("setting", name="ssl_protocols", value="TLSv1.2 TLSv1.3") == set() and f("setting", name="ssl_protocols", value="TLSv1 TLSv1.2") == {"setting_old"}
    assert f("setting", name="SSLProtocol", value="all -SSLv3 -TLSv1 -TLSv1.1") == set() and f("setting", name="SSLProtocol", value="all -SSLv3") == {"setting_old"}
    assert f("setting", name="ssl_ciphers", value="HIGH:!aNULL:!MD5:!3DES:!RC4") == set() and f("setting", name="ssl_ciphers", value="ECDHE-RSA-AES128-SHA:RC4-SHA") == {"setting_old"}
    assert f("setting", name="Schannel TLS 1.0 Server", value="off") == set() and f("setting", name="Schannel TLS 1.2 Server", value="on") == set()
    assert f("library", name="openssl", version="3.5.4-1") == set() and f("library", name="openssh-server", version="1:10.0p1-7") == set() and f("library", name="libssl3t64", version="3.0.13-0ubuntu3") == {"library_no_pq"}
    assert f("certificate", key="ML-DSA", bits=0, signature="ML-DSA-65", not_after="2040-01-01T00:00:00Z") == set()
    assert f("certificate", key="RSA", bits=4096, signature="SHA1-RSA", self_signed=True, not_after="2030-01-01T00:00:00Z") == {"cert_quantum"}
    assert f("tls", versions=["TLS 1.2"], no_clear_answer=["TLS 1.3"], weak=[]) == set()                       # not sure, so nothing is claimed
    assert f("cloud_key", spec="SYMMETRIC_DEFAULT", enabled=True, rotation="on") == set() and f("cloud_key", spec="EC_SIGN_P256_SHA256", enabled=True) == {"cloud_quantum"} == f("cloud_key", spec="RSA-HSM 2048", enabled=True)
    assert f("cloud_key", spec="GOOGLE_SYMMETRIC_ENCRYPTION", enabled=True, rotation="on") == set() and f("cloud_tls", policy="ELBSecurityPolicy-TLS13-1-2-2021-06") == set()
    assert cryptorules.readiness([])["score"] is None


# ── The real program ─────────────────────────────────────────

@pytest.fixture(scope="module")
def url(client):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error", lifespan="off"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True


@pytest.fixture(scope="module")
def programs(tmp_path_factory):
    out = tmp_path_factory.mktemp("bin")
    subprocess.run([GO, "build", "-o", f"{out}/", "./cmd/..."], cwd=ROOT / "collector", check=True, env={**os.environ, "CGO_ENABLED": "0"})
    return out


class Program:
    def __init__(self, programs, folder, person, address, **settings):
        self.command, self.folder, self.process = [str(programs / "collector"), "-dir", str(folder)], folder, None
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "collector.json").write_text(json.dumps({"api": address, "record_file": str(folder / "sent.log"), **settings}))
        made = person.call("POST", "/collectors", json={"name": "Real one"}).json()
        self.id = made["id"]
        self.enrolled = self.say("enroll", made["code"])

    def say(self, *words):
        return subprocess.run([*self.command, *words], capture_output=True, text=True, timeout=60)

    def run(self):
        self.process = subprocess.Popen([*self.command, "run"], stdout=open(self.folder / "log", "w"), stderr=subprocess.STDOUT)

    def end(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
        return self.process and self.process.wait(20)


def until(check, seconds=60):
    for _ in range(seconds * 5):
        if found := check():
            return found
        time.sleep(0.2)
    raise AssertionError("It took too long")


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(collectors, "WAIT", 1)


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    if os.geteuid() != 0 or not all(map(shutil.which, ("nginx", "openssl", "ip", "go"))) or not (shutil.which("sshd") or os.path.exists("/usr/sbin/sshd")):
        pytest.skip("The lab needs root, nginx, sshd, openssl and Go")
    from lab import Lab
    found = Lab(tmp_path_factory.mktemp("lab")).start()
    yield found
    found.stop()


@needs_go
def test_the_real_collector_in_the_lab(url, org, programs, tmp_path, lab, quick):
    """Every service in the lab is judged exactly right: nothing missed, no false alarm, and the forbidden one untouched."""
    from lab import CERTIFICATES, TRUTH, touched
    p = Program(programs, tmp_path / "c", org["admin"], url, allow_networks=["10.77.0.0/27"], deny_networks=["10.77.0.24"], allow_computer=True, folders=[str(lab.folder)])
    assert p.enrolled.returncode == 0, p.enrolled.stderr
    assert os.stat(p.folder / "identity.json").st_mode & 0o077 == 0
    p.run()
    try:
        until(lambda: org["admin"].call("GET", "/collectors").json()["collectors"][0]["online"])
        for body in ({"kind": "network", "networks": ["10.77.0.0/27"], "authorized": True}, {"kind": "computer", "authorized": True}):
            assert org["admin"].call("POST", f"/collectors/{p.id}/scans", json=body).status_code == 201
        runs = until(lambda: (r := org["admin"].call("GET", "/collectors").json()["runs"]) and len(r) == 2 and all(x["status"] != "running" for x in r) and r)
        assert {r["status"] for r in runs} == {"done"}, runs
    finally:
        assert p.end() == 0
    items = org["viewer"].call("GET", "/estate/items?limit=5000").json()["items"]
    network = [i for i in items if i["source"] == "network"]
    rules = lambda i: {f["rule"] for f in i["findings"]}  # noqa: E731
    assert {i["name"]: (i["kind"], rules(i)) for i in network if i["kind"] != "certificate"} == TRUTH
    assert {i["data"]["where"]: rules(i) for i in network if i["kind"] == "certificate"} == CERTIFICATES
    assert not touched
    keys = [i for i in items if i["kind"] == "key_file"]
    assert {i["data"]["path"].rsplit("/")[-1] for i in keys if rules(i)} == {"ca.key"} and len(keys) > 8
    sent = (p.folder / "sent.log").read_text()
    for file in lab.folder.glob("*.key"):               # no part of any key, in any encoding of the file
        assert file.read_text().splitlines()[1] not in sent and base64.b64decode("".join(file.read_text().splitlines()[1:-1])).hex()[60:120] not in sent
    assert "PRIVATE KEY-----" not in sent


@needs_go
def test_stops_limits_and_revoking_the_real_program(url, org, programs, tmp_path, quick):
    p = Program(programs, tmp_path / "c", org["admin"], url, allow_networks=["10.88.0.0/20"], max_per_second=20)
    p.run()
    runs = lambda: org["admin"].call("GET", "/collectors").json()["runs"]  # noqa: E731
    long = {"kind": "network", "networks": ["10.88.0.0/20"], "per_second": 1000, "authorized": True}
    try:
        until(lambda: org["admin"].call("GET", "/collectors").json()["collectors"][0]["online"])
        org["admin"].call("POST", f"/collectors/{p.id}/scans", json=long)
        first = until(lambda: next((r for r in runs() if r["total"]), None))
        assert first["done"] < 20 * 60                                         # 20 a second is the local limit; the website asked for 1000
        started = time.time()
        org["member"].call("POST", "/collectors/stop")
        until(lambda: runs()[0]["status"] == "stopped", 15)
        assert time.time() - started < 12
        org["owner"].call("POST", "/collectors/resume")
        org["admin"].call("POST", f"/collectors/{p.id}/scans", json=long)
        until(lambda: runs()[0]["status"] == "running" and len(runs()) == 2, 20)
        assert "Stopped" in p.say("stop").stdout                               # now on the computer itself
        until(lambda: runs()[0]["status"] == "stopped", 15)
        until(lambda: org["admin"].call("GET", "/collectors").json()["collectors"][0]["local_stop"], 15)
        p.say("resume")
        org["admin"].call("POST", f"/collectors/{p.id}/revoke")
        assert p.process.wait(20) == 3
    finally:
        p.end()
    assert not (p.folder / "identity.json").exists() and "revoked" in (p.folder / "log").read_text()


@needs_go
def test_the_local_file_has_the_last_word(programs, tmp_path):
    tool = str(programs / "collector")
    say = lambda settings, *words: ((tmp_path / "collector.json").write_text(json.dumps(settings)), subprocess.run([tool, "-dir", str(tmp_path), *words], capture_output=True, text=True, timeout=30))[1]  # noqa: E731
    assert "none of these addresses is allowed" in say({"allow_networks": []}, "preview", "network").stderr
    for net in ("8.8.8.0/28", "127.0.0.0/28", "169.254.169.254/32"):          # even if someone allows them
        assert "none of these" in say({"allow_networks": [net]}, "preview", "network").stderr, net
    assert "allow_computer is off" in say({}, "preview", "computer").stderr and "not in allow_clouds" in say({}, "preview", "aws").stderr
    assert "unknown field" in say({"max_per_secnd": 5}, "status").stderr
    assert "https" in say({"api": "http://evil.example"}, "enroll", "x").stderr


@needs_go
def test_mutual_tls_through_the_real_gateway(client, url, org, programs, tmp_path, quick, monkeypatch):
    import ipaddress
    secret, key = secrets.token_hex(20), ec.generate_private_key(ec.SECP256R1())
    monkeypatch.setattr(collectors, "GATEWAY_SECRET", secret), monkeypatch.setattr(collectors, "REQUIRE_MTLS", True)
    now, name = datetime.datetime.now(datetime.timezone.utc), x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "gateway")])
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(5).not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(5)).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False).add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256())
    (tmp_path / "g.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "g.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tmp_path / "ca.pem").write_text(client.get("/collector/ca").text)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    gateway = subprocess.Popen([programs / "gateway"], env={"LISTEN": f"127.0.0.1:{port}", "API": url, "TLS_CERT": str(tmp_path / "g.pem"), "TLS_KEY": str(tmp_path / "g.key"), "COLLECTOR_CA": str(tmp_path / "ca.pem"), "COLLECTOR_GATEWAY_SECRET": secret}, stderr=subprocess.DEVNULL)
    address = f"https://127.0.0.1:{port}"
    try:
        until(lambda: socket.socket().connect_ex(("127.0.0.1", port)) == 0, 10)
        p = Program(programs, tmp_path / "c", org["admin"], address, ca_file=str(tmp_path / "g.pem"), allow_networks=["10.0.0.0/24"])
        assert p.enrolled.returncode == 0, p.enrolled.stderr
        p.run()
        assert until(lambda: next((c for c in org["admin"].call("GET", "/collectors").json()["collectors"] if c["online"]), None))["mtls"] is True
        p.end()
        import requests
        ask = lambda path, **k: requests.post(address + path, json={}, verify=str(tmp_path / "g.pem"), timeout=10, **k)  # noqa: E731
        assert ask("/collector/poll").status_code == 401 and "client certificate" in ask("/collector/poll").text
        assert ask("/auth/login").status_code == 404 and requests.get(address + "/estate", verify=str(tmp_path / "g.pem"), timeout=10).status_code == 404
        # Around the gateway, or with a certificate of another collector, a good signature is not enough
        b = Box(client, org["admin"], "Direct")
        assert b.enroll().status_code == 401
        monkeypatch.setattr(collectors, "REQUIRE_MTLS", False)
        assert b.enroll().status_code == 200
        monkeypatch.setattr(collectors, "REQUIRE_MTLS", True)
        assert b.poll().status_code == 401 and b.post("/collector/poll", {}, headers={"X-QG-Gateway": secret, "X-QG-Client-Cert": "0" * 64}).status_code == 401
        mine = x509.load_pem_x509_certificate(b.certificate.encode()).fingerprint(hashes.SHA256()).hex()
        assert b.post("/collector/poll", {}, headers={"X-QG-Gateway": secret, "X-QG-Client-Cert": mine}).status_code == 200
        # A certificate that names a collector but was not made by us
        fake = ec.generate_private_key(ec.SECP256R1())
        own = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(fake.public_key()).serial_number(6).not_valid_before(now - datetime.timedelta(1)).not_valid_after(now + datetime.timedelta(5)).sign(fake, hashes.SHA256())
        (tmp_path / "f.pem").write_bytes(own.public_bytes(serialization.Encoding.PEM) + fake.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with pytest.raises(requests.exceptions.RequestException):
            r = ask("/collector/poll", cert=str(tmp_path / "f.pem"))
            raise requests.exceptions.SSLError if r.status_code == 401 else AssertionError(r.text)
    finally:
        gateway.terminate()


