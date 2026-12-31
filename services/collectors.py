"""Enterprise Collectors: connecting them, telling them what to scan, stopping them, and taking in what they find.

A collector always calls us; we never call it. Each request carries a signature made with a key that never leaves the
collector, over the method, path, time, a one-time number and the body. Where the gateway (collector/cmd/gateway) ends
TLS, the same key also proves itself in the TLS handshake (mTLS), and we check that both are the same certificate.

The customer's own settings file decides what may be scanned at all. We can ask for less than that, never for more."""

import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import uuid

import psycopg2.extras
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.fernet import InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import BackgroundTasks, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

import api
from api import app, audit, db_cursor, limiter, require, system_cursor
from core import sessions, totp
from core.rbac import Perm
from services import accounts, estate
from services.accounts import not_demo

logger = logging.getLogger("quantumguard")
MOST_COLLECTORS, MOST_ITEMS, MOST_ADDRESSES = 20, 50_000, 4096
WAIT = int(os.getenv("COLLECTOR_POLL_SECONDS", "20"))
CERT_DAYS = 90
REQUIRE_MTLS = os.getenv("COLLECTOR_REQUIRE_MTLS") == "true"
GATEWAY_SECRET = os.getenv("COLLECTOR_GATEWAY_SECRET", "")
if REQUIRE_MTLS and len(GATEWAY_SECRET) < 32:
    raise RuntimeError("COLLECTOR_REQUIRE_MTLS needs COLLECTOR_GATEWAY_SECRET with at least 32 characters")
NOW = datetime.timezone.utc


# ── Who is calling ───────────────────────────────────────────

def authority() -> tuple[x509.Certificate, ec.EllipticCurvePrivateKey]:
    """Our own small certificate authority, only for collectors. Made at first use; its key is sealed in the database."""
    with system_cursor() as cur:
        cur.execute("SELECT * FROM collector_authority")
        row = cur.fetchone()
        if not row:
            key = ec.generate_private_key(ec.SECP384R1())
            name, now = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "QuantumGuard collectors")]), datetime.datetime.now(NOW)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=3650))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                    .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True).sign(key, hashes.SHA384()))
            cur.execute("INSERT INTO collector_authority (certificate, sealed_key) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                        (cert.public_bytes(serialization.Encoding.PEM).decode(), totp.seal(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())))
            cur.execute("SELECT * FROM collector_authority")
            row = cur.fetchone()
    try:
        key = totp.unseal(row["sealed_key"])
    except InvalidToken:
        logger.error("The collector authority is sealed with another JWT_SECRET_KEY. See docs/KEY-ROTATION.md")
        raise HTTPException(status_code=503, detail="Collectors cannot be enrolled right now. The people who run this service must finish changing a key.")
    return x509.load_pem_x509_certificate(row["certificate"].encode()), serialization.load_pem_private_key(key.encode(), None)


def _issue(csr_text: str, collector_id: str) -> dict:
    """A client certificate for the key in the request. Nothing else in the request is believed."""
    try:
        csr = x509.load_pem_x509_csr(csr_text.encode())
        key = csr.public_key()
        good = csr.is_signature_valid and isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
    except (ValueError, TypeError):
        good = False
    if not good:
        raise HTTPException(status_code=400, detail="The certificate request is not valid.")
    ca, signer = authority()
    now = datetime.datetime.now(NOW)
    ends = now + datetime.timedelta(days=CERT_DAYS)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, collector_id)])).issuer_name(ca.subject).public_key(key)
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(ends)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True).add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]), False)
            .sign(signer, hashes.SHA384()))
    return {"certificate": cert.public_bytes(serialization.Encoding.PEM).decode(), "expires": ends, "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
            "public_key": key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()}


def _gateway(request: Request) -> str | None:
    """The certificate that the gateway saw, or None if this did not come through it."""
    said = request.headers.get("x-qg-gateway", "")
    if GATEWAY_SECRET and hmac.compare_digest(said.encode(), GATEWAY_SECRET.encode()):
        return request.headers.get("x-qg-client-cert", "")
    return None


class Refused(Exception):
    def __init__(self, text: str, revoked: bool = False):
        self.text, self.revoked = text, revoked


@app.exception_handler(Refused)
async def _refused(request: Request, exc: Refused):
    return JSONResponse({"detail": exc.text, "revoked": exc.revoked}, status_code=401)


async def caller(request: Request) -> dict:
    """The collector that signed this request. Everything after this sees only its organization's rows."""
    head, body = request.headers, await request.body()
    collector_id, when, nonce = head.get("x-qg-collector", ""), head.get("x-qg-time", ""), head.get("x-qg-nonce", "")
    if not re.fullmatch(r"[0-9a-f-]{36}", collector_id) or not re.fullmatch(r"\d{10}", when) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise Refused("This address is for collectors.")
    from starlette.concurrency import run_in_threadpool
    found = await run_in_threadpool(_verify, request, collector_id, when, nonce, body)
    api._request_scope.get()["key_org"] = found["org_id"]
    request.state.identity = {"kind": "collector", "id": collector_id, "org_id": found["org_id"]}
    return found


def _verify(request: Request, collector_id: str, when: str, nonce: str, body: bytes) -> dict:
    accounts.need_db()
    with system_cursor() as cur:
        cur.execute("SELECT * FROM collectors WHERE id = %s", (collector_id,))
        row = cur.fetchone()
    if not row or not row["public_key"]:
        raise Refused("This collector is not known here.")
    now = datetime.datetime.now(NOW)
    message = "\n".join(["quantumguard-collector-v1", collector_id, request.method, request.url.path, when, nonce, hashlib.sha256(body).hexdigest()]).encode()
    try:
        signature = base64.b64decode(request.headers.get("x-qg-signature", ""), validate=True)
    except ValueError:
        raise Refused("The signature is not valid.")
    fingerprint = None
    for key, mark in ((row["public_key"], row["fingerprint"]), (row["old_key"] if row["old_until"] and row["old_until"] > now else None, row["old_fingerprint"])):
        if key:
            try:
                serialization.load_pem_public_key(key.encode()).verify(signature, message, ec.ECDSA(hashes.SHA256()))
                fingerprint = mark
                break
            except InvalidSignature:
                continue
    if fingerprint is None:
        raise Refused("The signature is not valid.")
    # Only the real collector learns that it was revoked: anyone else could not have signed
    if row["status"] == "revoked":
        raise Refused("This collector was revoked.", revoked=True)
    if abs(now.timestamp() - int(when)) > 300:
        raise Refused("The clock of this computer is wrong by more than five minutes.")
    if row["cert_expires"] < now and row["fingerprint"] == fingerprint:
        raise Refused("The certificate of this collector has expired. Enroll it again.")
    seen = _gateway(request)
    if seen is not None and not hmac.compare_digest(seen.encode(), fingerprint.encode()):
        raise Refused("The TLS certificate belongs to another collector.")
    if REQUIRE_MTLS and seen is None:
        raise Refused("Collectors must connect through the mTLS gateway.")
    with system_cursor() as cur:
        cur.execute("INSERT INTO collector_nonces (nonce, expires_at) VALUES (%s, NOW() + INTERVAL '11 minutes') ON CONFLICT DO NOTHING", (nonce,))
        if not cur.rowcount:
            raise Refused("This request was already used.")
    return {**dict(row), "via_mtls": seen is not None}


# ── For people ───────────────────────────────────────────────

class NewCollector(BaseModel):
    name: str = Field(min_length=2, max_length=80)


def _collector(cur, org_id: str, collector_id: str) -> dict:
    cur.execute("SELECT * FROM collectors WHERE id = %s AND org_id = %s FOR UPDATE", (collector_id, org_id))
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Collector not found.")
    return dict(row)


@app.get("/collectors", tags=["Collectors"])
def list_collectors(ctx: dict = Depends(require(Perm.SCAN_READ))):
    org_id = ctx["org"]["id"]
    with db_cursor() as cur:
        cur.execute("""SELECT id, name, status, host, platform, version, allows, local_stop, mtls, last_seen, cert_expires, code_expires, created_at,
                              last_seen > NOW() - make_interval(secs => %s) AS online FROM collectors WHERE org_id = %s ORDER BY status = 'revoked', name""", (WAIT * 3 + 60, org_id))
        found = [dict(r) for r in cur.fetchall()]
        cur.execute("""SELECT s.id, s.collector_id, s.kind, s.networks, s.ports, s.provider, s.per_second, s.every, s.next_at, s.authorized_name, s.created_at
                       FROM collector_scans s WHERE s.org_id = %s AND (s.next_at IS NOT NULL) ORDER BY s.created_at DESC""", (org_id,))
        scans = [dict(r) for r in cur.fetchall()]
        cur.execute("""SELECT r.*, s.kind, s.networks, s.provider, s.every, s.authorized_name, c.name AS collector FROM collector_runs r JOIN collector_scans s ON s.id = r.scan_id JOIN collectors c ON c.id = r.collector_id
                       WHERE r.org_id = %s ORDER BY r.started_at DESC LIMIT 50""", (org_id,))
        runs = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT collectors_stopped_at FROM organizations WHERE id = %s", (org_id,))
        stopped = cur.fetchone()["collectors_stopped_at"]
    return {"collectors": found, "waiting": scans, "runs": runs, "stopped_at": stopped, "limit": MOST_COLLECTORS, "mtls_required": REQUIRE_MTLS, "address": os.getenv("COLLECTOR_URL", "")}


def _code() -> tuple[str, str]:
    code = "qgc-" + secrets.token_urlsafe(32)
    return code, hashlib.sha256(code.encode()).hexdigest()


@app.post("/collectors", tags=["Collectors"], status_code=201)
@limiter.limit("30/hour")
def add_collector(request: Request, body: NewCollector, ctx: dict = Depends(require(Perm.COLLECTOR_MANAGE))):
    not_demo(ctx["user"])
    sessions.need_fresh(ctx["user"])
    collector_id, org_id = str(uuid.uuid4()), ctx["org"]["id"]
    code, digest = _code()
    with db_cursor() as cur:
        cur.execute("SELECT id FROM organizations WHERE id = %s FOR UPDATE", (org_id,))
        cur.execute("SELECT COUNT(*) AS n FROM collectors WHERE org_id = %s AND status <> 'revoked'", (org_id,))
        if cur.fetchone()["n"] >= MOST_COLLECTORS:
            raise HTTPException(status_code=409, detail=f"You have reached the limit of {MOST_COLLECTORS} collectors.")
        cur.execute("INSERT INTO collectors (id, org_id, name, code_hash, code_expires, created_by) VALUES (%s, %s, %s, %s, NOW() + INTERVAL '1 day', %s)", (collector_id, org_id, body.name.strip(), digest, ctx["user"]["id"]))
    audit(request, "collector.add", ctx["user"], org_id, f"collector:{collector_id}")
    accounts._tell(ctx["user"], f"A new collector for {ctx['org']['name']}", f"The collector is called {body.name.strip()}. If you did not add it, revoke it on the Collectors page.", request)
    return {"id": collector_id, "code": code, "message": "Use this code within 24 hours. It works once and is not shown again."}


@app.post("/collectors/{collector_id}/revoke", tags=["Collectors"])
@limiter.limit("60/hour")
def revoke_collector(request: Request, collector_id: str, ctx: dict = Depends(require(Perm.COLLECTOR_MANAGE))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        _collector(cur, ctx["org"]["id"], collector_id)
        cur.execute("UPDATE collectors SET status = 'revoked', code_hash = NULL, old_key = NULL WHERE id = %s", (collector_id,))
        cur.execute("UPDATE collector_scans SET next_at = NULL WHERE collector_id = %s", (collector_id,))
        cur.execute("UPDATE collector_runs SET status = 'stopped', ended_at = NOW() WHERE collector_id = %s AND status = 'running'", (collector_id,))
    audit(request, "collector.revoke", ctx["user"], ctx["org"]["id"], f"collector:{collector_id}")
    return {"message": "Revoked. It stops at its next contact and deletes its key. What it found is kept."}


@app.delete("/collectors/{collector_id}", tags=["Collectors"])
@limiter.limit("60/hour")
def delete_collector(request: Request, collector_id: str, ctx: dict = Depends(require(Perm.COLLECTOR_MANAGE))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        if _collector(cur, ctx["org"]["id"], collector_id)["status"] == "active":
            raise HTTPException(status_code=409, detail="Revoke the collector first.")
        cur.execute("DELETE FROM collectors WHERE id = %s", (collector_id,))
    audit(request, "collector.delete", ctx["user"], ctx["org"]["id"], f"collector:{collector_id}")
    return {"message": "Deleted, with everything it found."}


@app.post("/collectors/stop", tags=["Collectors"])
def stop_all(request: Request, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    """The emergency stop. Whoever may scan may stop, without confirming anything first."""
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("UPDATE organizations SET collectors_stopped_at = COALESCE(collectors_stopped_at, NOW()) WHERE id = %s", (ctx["org"]["id"],))
    audit(request, "collector.stop_all", ctx["user"], ctx["org"]["id"])
    return {"message": "Stop sent. Running scans end within seconds and no new ones start."}


@app.post("/collectors/resume", tags=["Collectors"])
@limiter.limit("60/hour")
def resume_all(request: Request, ctx: dict = Depends(require(Perm.COLLECTOR_MANAGE))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("UPDATE organizations SET collectors_stopped_at = NULL WHERE id = %s", (ctx["org"]["id"],))
    audit(request, "collector.resume", ctx["user"], ctx["org"]["id"])
    return {"message": "Collectors may scan again."}


class NewScan(BaseModel):
    kind: str = Field(pattern="^(network|computer|cloud)$")
    networks: list[str] = Field([], max_length=32)
    ports: list[int] = Field([], max_length=50)
    provider: str = Field("", pattern="^(|aws|azure|gcp)$")
    per_second: int = Field(0, ge=0, le=1000)
    every: str = Field("once", pattern="^(once|daily|weekly)$")
    authorized: bool = False


def _networks(given: list[str]) -> list[str]:
    out, size = [], 0
    for text in given:
        try:
            net = ipaddress.ip_network(text.strip(), strict=False)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"{text[:60]} is not a network such as 10.1.2.0/24.")
        inside = net.is_private and not (net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified) or net.version == 4 and net.subnet_of(ipaddress.ip_network("100.64.0.0/10"))
        if not inside:
            raise HTTPException(status_code=400, detail=f"{net} is not a private network. Collectors scan internal addresses only. Check public domains on the Assets page.")
        size += net.num_addresses
        out.append(str(net))
    if not out:
        raise HTTPException(status_code=400, detail="Enter at least one network.")
    if size > MOST_ADDRESSES:
        raise HTTPException(status_code=400, detail=f"That is {size:,} addresses. One scan covers at most {MOST_ADDRESSES:,}, which is a /20. Split it.")
    return out


@app.post("/collectors/{collector_id}/scans", tags=["Collectors"], status_code=201)
@limiter.limit("60/hour")
def add_scan(request: Request, collector_id: str, body: NewScan, ctx: dict = Depends(require(Perm.COLLECTOR_MANAGE))):
    not_demo(ctx["user"])
    if not body.authorized:
        raise HTTPException(status_code=400, detail="Confirm that your organization owns these systems or has permission to scan them.")
    networks = _networks(body.networks) if body.kind == "network" else []
    if any(not 0 < p < 65536 for p in body.ports):
        raise HTTPException(status_code=400, detail="Ports are numbers from 1 to 65535.")
    if body.kind == "cloud" and not body.provider:
        raise HTTPException(status_code=400, detail="Choose a cloud provider.")
    with db_cursor() as cur:
        c = _collector(cur, ctx["org"]["id"], collector_id)
        if c["status"] != "active":
            raise HTTPException(status_code=409, detail="This collector is not connected.")
        allows = c["allows"]
        if body.kind == "network" and not any(ipaddress.ip_network(n).overlaps(ipaddress.ip_network(a, strict=False)) for n in networks for a in allows.get("networks", []) if ipaddress.ip_network(n).version == ipaddress.ip_network(a, strict=False).version):
            raise HTTPException(status_code=409, detail="The settings on that computer allow none of these networks. Whoever runs it must add them to allow_networks.")
        if body.kind == "computer" and not allows.get("computer") or body.kind == "cloud" and body.provider not in allows.get("clouds", []):
            raise HTTPException(status_code=409, detail="The settings on that computer do not allow this kind of scan.")
        cur.execute("SELECT COUNT(*) AS n FROM collector_scans WHERE collector_id = %s AND next_at IS NOT NULL", (collector_id,))
        if cur.fetchone()["n"] >= 20:
            raise HTTPException(status_code=409, detail="This collector already has 20 scans waiting or scheduled.")
        scan_id = str(uuid.uuid4())
        cur.execute("""INSERT INTO collector_scans (id, org_id, collector_id, kind, networks, ports, provider, per_second, every, next_at, authorized_by, authorized_name) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW(), %s, %s)""",
                    (scan_id, ctx["org"]["id"], collector_id, body.kind, networks, sorted(set(body.ports)), body.provider if body.kind == "cloud" else "", body.per_second, body.every, ctx["user"]["id"], ctx["user"].get("name") or ctx["user"]["email"]))
    audit(request, "collector.scan", ctx["user"], ctx["org"]["id"], f"{body.kind} {body.provider} {' '.join(networks)} {body.every} authorized collector:{collector_id}")
    return {"id": scan_id, "message": f"The collector starts within {WAIT} seconds if it is online."}


@app.delete("/collectors/scans/{scan_id}", tags=["Collectors"])
@limiter.limit("60/hour")
def cancel_scan(request: Request, scan_id: str, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    """Ends the schedule, and the scan itself if it is running."""
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("UPDATE collector_scans SET next_at = NULL WHERE id = %s AND org_id = %s", (scan_id, ctx["org"]["id"]))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Scan not found.")
        cur.execute("UPDATE collector_runs SET cancel = TRUE WHERE scan_id = %s AND status = 'running'", (scan_id,))
    audit(request, "collector.scan_cancel", ctx["user"], ctx["org"]["id"], f"scan:{scan_id}")
    return {"message": "Cancelled."}


# ── For collectors ───────────────────────────────────────────

class Enroll(BaseModel):
    code: str = Field(max_length=100)
    csr: str = Field(max_length=4000)
    host: str = Field("", max_length=255)
    platform: str = Field("", max_length=60)
    version: str = Field("", max_length=60)


@app.get("/collector/ca", tags=["Collectors"], response_class=PlainTextResponse)
@limiter.limit("60/hour")
def collector_ca(request: Request):
    """The certificate that the mTLS gateway needs. It is public."""
    accounts.need_db()
    return authority()[0].public_bytes(serialization.Encoding.PEM).decode()


@app.post("/collector/enroll", tags=["Collectors"])
@limiter.limit("20/hour")
def enroll(request: Request, body: Enroll):
    accounts.need_db()
    if REQUIRE_MTLS and _gateway(request) is None:
        raise HTTPException(status_code=401, detail="Collectors must connect through the mTLS gateway.")
    digest = hashlib.sha256(body.code.encode()).hexdigest()
    with system_cursor() as cur:            # take the code first, so that two computers cannot use it at once
        cur.execute("UPDATE collectors SET code_hash = NULL WHERE code_hash = %s AND code_expires > NOW() AND status = 'waiting' RETURNING id, org_id, name", (digest,))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="This code is wrong, already used or older than 24 hours.")
    try:
        made = _issue(body.csr, row["id"])
    except HTTPException:
        with system_cursor() as cur:
            cur.execute("UPDATE collectors SET code_hash = %s WHERE id = %s", (digest, row["id"]))
        raise
    with system_cursor() as cur:
        cur.execute("""UPDATE collectors SET status = 'active', public_key = %s, fingerprint = %s, cert_expires = %s, host = %s, platform = %s, version = %s WHERE id = %s""",
                    (made["public_key"], made["fingerprint"], made["expires"], body.host, body.platform, body.version, row["id"]))
    audit(request, "collector.enroll", None, row["org_id"], f"collector:{row['id']} {body.host}")
    return {"id": row["id"], "name": row["name"], "certificate": made["certificate"]}


class Renew(BaseModel):
    csr: str = Field(max_length=4000)


@app.post("/collector/renew", tags=["Collectors"])
def renew(request: Request, body: Renew, me: dict = Depends(caller)):
    made = _issue(body.csr, me["id"])
    with system_cursor() as cur:
        cur.execute("""UPDATE collectors SET old_key = public_key, old_fingerprint = fingerprint, old_until = LEAST(cert_expires, NOW() + INTERVAL '1 day'), public_key = %s, fingerprint = %s, cert_expires = %s WHERE id = %s AND status = 'active'""",
                    (made["public_key"], made["fingerprint"], made["expires"], me["id"]))
    audit(request, "collector.renew", None, me["org_id"], f"collector:{me['id']}")
    return {"certificate": made["certificate"]}


class Poll(BaseModel):
    version: str = Field("", max_length=60)
    platform: str = Field("", max_length=60)
    host: str = Field("", max_length=255)
    stopped: bool = False
    job: str = Field("", max_length=40)
    done: int = Field(0, ge=0)
    total: int = Field(0, ge=0)
    networks: list[str] | None = Field(None, max_length=200)
    computer: bool = False
    clouds: list[str] | None = Field(None, max_length=10)


@app.post("/collector/poll", tags=["Collectors"])
def poll(request: Request, body: Poll, me: dict = Depends(caller)):
    nets = [str(ipaddress.ip_network(n, strict=False)) for n in (body.networks or []) if re.fullmatch(r"[0-9a-fA-F.:/]{3,50}", n) and _is_net(n)]
    allows = {"networks": nets, "computer": body.computer, "clouds": [c for c in body.clouds or [] if c in ("aws", "azure", "gcp")]}
    out = {"stop": False, "cancel": False, "job": None, "wait": WAIT, "renew": me["cert_expires"] < datetime.datetime.now(NOW) + datetime.timedelta(days=30)}
    with db_cursor() as cur:
        cur.execute("SELECT status FROM collectors WHERE id = %s FOR UPDATE", (me["id"],))
        if cur.fetchone()["status"] != "active":
            raise Refused("This collector was revoked.", revoked=True)
        cur.execute("""UPDATE collectors SET last_seen = NOW(), host = %s, platform = %s, version = %s, allows = %s, local_stop = %s, mtls = %s, offline_alerted = FALSE WHERE id = %s""",
                    (body.host, body.platform, body.version, json.dumps(allows), body.stopped, me["via_mtls"], me["id"]))
        cur.execute("SELECT collectors_stopped_at IS NOT NULL AS stop FROM organizations WHERE id = %s", (me["org_id"],))
        out["stop"] = cur.fetchone()["stop"]
        cur.execute("SELECT id, cancel, heard_at < NOW() - INTERVAL '90 seconds' AS silent FROM collector_runs WHERE collector_id = %s AND status = 'running'", (me["id"],))
        run = cur.fetchone()
        if run and run["id"] == body.job:
            out["cancel"] = run["cancel"]
            cur.execute("UPDATE collector_runs SET done = GREATEST(done, LEAST(%s, 2000000000)), total = LEAST(%s, 2000000000), heard_at = NOW() WHERE id = %s", (body.done, body.total, run["id"]))
        elif run and not body.job and run["silent"]:      # it does not know this scan: it was restarted
            cur.execute("UPDATE collector_runs SET status = 'failed', error = 'The collector was restarted during this scan.', ended_at = NOW() WHERE id = %s", (run["id"],))
            run = None
        if run is None and body.job:                      # we ended this one, for example because the collector was silent
            out["cancel"] = True
        if run is None and not body.job and not out["stop"] and not body.stopped:
            cur.execute("SELECT * FROM collector_scans WHERE collector_id = %s AND next_at <= NOW() ORDER BY next_at LIMIT 1 FOR UPDATE", (me["id"],))
            if scan := cur.fetchone():
                step = {"once": None, "daily": "1 day", "weekly": "7 days"}[scan["every"]]
                cur.execute("UPDATE collector_scans SET next_at = NOW() + %s::interval WHERE id = %s", (step, scan["id"]))
                run_id = str(uuid.uuid4())
                cur.execute("INSERT INTO collector_runs (id, org_id, scan_id, collector_id) VALUES (%s, %s, %s, %s)", (run_id, me["org_id"], scan["id"], me["id"]))
                out["job"] = {"id": run_id, "kind": scan["kind"], "networks": scan["networks"], "ports": scan["ports"], "provider": scan["provider"], "per_second": scan["per_second"], "connections": 0}
                out["wait"] = 2
        if run:
            out["wait"] = 3
    return out


def _is_net(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


# What a collector may say about each kind of thing. Anything else is refused, not stored
_S, _B, _I, _L = (str,), (bool,), (int,), (list,)
SHAPES = {
    "tls": {"port": _I, "starttls": _S, "versions": _L, "no_clear_answer": _L, "chosen": (dict,), "weak": _L, "post_quantum": _S, "group": _S, "certificate": _S, "certificate_unreadable": _B},
    "ssh": {"port": _I, "software": _S, "key_exchange": _L, "host_keys": _L, "ciphers": _L, "macs": _L},
    "port": {"port": _I},
    "certificate": {"sha256": _S, "where": _S, "subject": _S, "issuer": _S, "names": _L, "not_before": _S, "not_after": _S, "key": _S, "bits": _I, "signature": _S, "ca": _B, "self_signed": _B},
    "library": {"name": _S, "version": _S},
    "setting": {"path": _S, "line": _I, "name": _S, "value": _S},
    "key_file": {"path": _S, "type": _S, "protected": _B, "readable_by_all": _B},
    "ssh_key": {"path": _S, "type": _S, "bits": _I},
    "cloud_key": {"provider": _S, "region": _S, "id": _S, "spec": _S, "usage": _S, "enabled": _B, "rotation": _S},
    "cloud_certificate": {"provider": _S, "region": _S, "id": _S, "name": _S, "key": _S, "signature": _S, "not_after": _S, "status": _S},
    "cloud_tls": {"provider": _S, "region": _S, "id": _S, "name": _S, "port": _I, "policy": _S},
}
_KINDS = {"network": {"tls", "ssh", "port", "certificate"}, "computer": {"certificate", "library", "setting", "key_file", "ssh_key"}, "cloud": {"cloud_key", "cloud_certificate", "cloud_tls"}}


class Item(BaseModel):
    kind: str = Field(max_length=20)
    place: str = Field(min_length=1, max_length=400)
    key: str = Field(min_length=1, max_length=500)
    data: dict


class Results(BaseModel):
    job: str = Field(max_length=40)
    items: list[Item] = Field([], max_length=100)
    end: str = Field("", pattern="^(|done|failed|stopped)$")
    error: str = Field("", max_length=600)


def _clean(value, depth: int = 0) -> bool:
    if isinstance(value, str):
        return len(value) <= 600 and "PRIVATE KEY-----" not in value and "\0" not in value
    if isinstance(value, list) and depth == 0:
        return len(value) <= 80 and all(isinstance(v, str) and _clean(v, 1) for v in value)
    if isinstance(value, dict) and depth == 0:
        return len(value) <= 10 and all(_clean(k, 1) and isinstance(v, str) and _clean(v, 1) for k, v in value.items())
    return isinstance(value, bool) or isinstance(value, int) and abs(value) < 2 ** 31


def _check(item: Item, scan: dict) -> None:
    shape = SHAPES.get(item.kind)
    good = shape and item.kind in _KINDS[scan["kind"]] and all(k in shape and type(v) in shape[k] and _clean(v) for k, v in item.data.items()) and _clean(item.place) and _clean(item.key)
    if good and scan["kind"] == "network":          # only from the networks that were asked for
        good = _is_net(item.place) and "/" not in item.place and any(ipaddress.ip_address(item.place) in ipaddress.ip_network(n) for n in scan["networks"])
    if not good:
        raise HTTPException(status_code=422, detail=f"An item of kind {item.kind[:20]} was not in the expected form. Nothing from this message was stored.")


@app.post("/collector/results", tags=["Collectors"])
def results(request: Request, body: Results, later: BackgroundTasks, me: dict = Depends(caller)):
    org_id = me["org_id"]
    with db_cursor() as cur:
        cur.execute("SELECT r.*, s.kind, s.networks, s.ports, s.provider FROM collector_runs r JOIN collector_scans s ON s.id = r.scan_id WHERE r.id = %s AND r.collector_id = %s FOR UPDATE OF r", (body.job, me["id"]))
        run = cur.fetchone()
        if not run or run["status"] != "running":
            raise HTTPException(status_code=409, detail="This scan is not running.")
        source = run["provider"] if run["kind"] == "cloud" else run["kind"]
        fresh = 0
        if body.items:
            for item in body.items:
                _check(item, run)
            cur.execute("SELECT COUNT(*) AS n FROM crypto_items WHERE org_id = %s", (org_id,))
            if cur.fetchone()["n"] > MOST_ITEMS:
                raise HTTPException(status_code=409, detail=f"Your organization has reached the limit of {MOST_ITEMS:,} items.")
            unique = {(i.kind, i.place, i.key): i for i in body.items}
            stored = psycopg2.extras.execute_values(cur, """INSERT INTO crypto_items (org_id, collector_id, source, kind, place, key, port, data) VALUES %s
                ON CONFLICT (collector_id, kind, place, key) DO UPDATE SET data = EXCLUDED.data, last_seen = clock_timestamp(), gone_at = NULL, source = EXCLUDED.source, port = EXCLUDED.port RETURNING (xmax = 0) AS fresh""",
                [(org_id, me["id"], source, i.kind, i.place, i.key, _port(i), json.dumps(i.data)) for i in unique.values()], fetch=True)
            fresh = sum(r["fresh"] for r in stored)
        cur.execute("UPDATE collector_runs SET found = found + %s, fresh = fresh + %s, heard_at = NOW() WHERE id = %s", (len(body.items), fresh, run["id"]))
        if body.end:
            vanished = 0
            if body.end == "done":                  # only a complete scan can say that something is no longer there
                where, args = "collector_id = %s AND source = %s AND gone_at IS NULL AND last_seen < %s", [me["id"], source, run["started_at"]]
                if run["kind"] == "network":
                    where += " AND EXISTS (SELECT 1 FROM unnest(%s::cidr[]) n WHERE place::inet <<= n)"
                    args.append(run["networks"])
                    if run["ports"]:
                        where += " AND port = ANY(%s)"
                        args.append(run["ports"])
                cur.execute(f"UPDATE crypto_items SET gone_at = NOW() WHERE {where}", args)
                vanished = cur.rowcount
            cur.execute("UPDATE collector_runs SET status = %s, error = %s, vanished = %s, ended_at = NOW() WHERE id = %s", (body.end, body.error[:500], vanished, run["id"]))
    if body.end:
        audit(request, "collector.scan_end", None, org_id, f"{run['kind']} {body.end} collector:{me['id']}")
        later.add_task(estate.after_scan, org_id)
    return {}


def _port(item: Item) -> int | None:
    if item.kind == "certificate":
        found = re.search(r":(\d{1,5})$", str(item.data.get("where", "")))
        return int(found[1]) if found else None
    port = item.data.get("port")
    return port if type(port) is int else None


def tidy() -> None:
    """Called on a timer: silent collectors, scans that will never end, and old leftovers."""
    with system_cursor() as cur:
        cur.execute("DELETE FROM collector_nonces WHERE expires_at < NOW()")
        cur.execute("UPDATE collector_runs SET status = 'failed', error = 'The collector went silent during this scan.', ended_at = NOW() WHERE status = 'running' AND heard_at < NOW() - INTERVAL '30 minutes'")
        cur.execute("""WITH quiet AS (UPDATE collectors SET offline_alerted = TRUE WHERE status = 'active' AND NOT offline_alerted AND last_seen < NOW() - INTERVAL '1 day' RETURNING org_id, name)
                       INSERT INTO notifications (org_id, kind, title, body, link) SELECT org_id, 'collector', 'Collector offline: ' || name, 'It has not been in contact for a day, so its scheduled scans do not run.', '/app/estate/collectors' FROM quiet""")
        days = int(os.getenv("ESTATE_RETENTION_DAYS", "365"))
        cur.execute("DELETE FROM crypto_items WHERE gone_at < NOW() - make_interval(days => %s)", (days,))
        cur.execute("DELETE FROM collector_scans WHERE next_at IS NULL AND created_at < NOW() - make_interval(days => %s)", (days,))
        cur.execute("DELETE FROM collector_runs WHERE ended_at < NOW() - make_interval(days => %s)", (days,))
        cur.execute("DELETE FROM estate_days WHERE day < NOW() - INTERVAL '3 years'")
