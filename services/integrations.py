"""Connections to a company's own tools. Two kinds:

Streams (Splunk, Microsoft Sentinel, webhook) receive every new finding, and retry when the other side is away.
Tickets (Jira, ServiceNow, GitHub) are made when a person asks for one, never by themselves.

Addresses typed by customers go through core/fetch.py, which refuses anything inside our own network."""

import base64
import datetime
import hashlib
import hmac
import json
import logging
import re
from urllib.parse import quote, urlsplit
import uuid

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field

from api import app, audit, db_cursor, limiter, require, system_cursor
from core import brand, fetch, sessions, totp
from core.netguard import BlockedTarget
from core.rbac import Perm
from services import estate
from services.accounts import not_demo

logger = logging.getLogger("quantumguard")
MICROSOFT, GITHUB = "https://login.microsoftonline.com", "https://api.github.com"
# The settings each one needs, and how they must look
_URL, _WORD = r"https?://[^\s/?#@]+(/[^\s?#]*)?", r"[A-Za-z0-9._-]{1,200}"
FIELDS = {
    "splunk": {"url": _URL, "index": r"[A-Za-z0-9_-]{0,80}"},
    "sentinel": {"tenant": _WORD, "client": _WORD, "url": _URL, "rule": _WORD, "stream": _WORD},
    "webhook": {"url": _URL},
    "jira": {"url": _URL, "email": r"[^@\s]+@[^@\s]+", "project": r"[A-Z][A-Z0-9_]{1,20}", "type": r"[A-Za-z -]{1,40}"},
    "servicenow": {"url": _URL, "user": r"\S{1,100}"},
    "github": {"repository": r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}"},
}
STREAMS, TICKETS = ("splunk", "sentinel", "webhook"), ("jira", "servicenow", "github")
MOST_TRIES = 10


def _send(kind: str, s: dict, secret: str, events: list[dict]) -> None:
    if kind == "splunk":
        body = "".join(json.dumps({"time": e["time"], "source": "quantumguard", "sourcetype": "quantumguard:finding", **({"index": s["index"]} if s.get("index") else {}), "event": e}) for e in events)
        fetch.send(s["url"].rstrip("/") + "/services/collector/event", body, {"Authorization": f"Splunk {secret}"})
    elif kind == "sentinel":
        token = fetch.ask_json(f"{MICROSOFT}/{quote(s['tenant'])}/oauth2/v2.0/token", {"client_id": s["client"], "client_secret": secret, "scope": "https://monitor.azure.com/.default", "grant_type": "client_credentials"})["access_token"]
        rows = [{"TimeGenerated": datetime.datetime.fromtimestamp(e["time"], datetime.timezone.utc).isoformat(), **{k: v for k, v in e.items() if k != "time"}} for e in events]
        fetch.send(f"{s['url'].rstrip('/')}/dataCollectionRules/{quote(s['rule'])}/streams/{quote(s['stream'])}?api-version=2023-01-01", json.dumps(rows), {"Authorization": f"Bearer {token}"})
    elif kind == "webhook":
        body = json.dumps({"events": events})
        now = str(int(datetime.datetime.now().timestamp()))
        fetch.send(s["url"], body, {"X-QuantumGuard-Time": now, "X-QuantumGuard-Signature": "sha256=" + hmac.new(secret.encode(), f"{now}.{body}".encode(), hashlib.sha256).hexdigest()})


def _ticket(kind: str, s: dict, secret: str, title: str, text: str) -> str:
    """Make a ticket and return its address."""
    basic = lambda user: {"Authorization": "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()}  # noqa: E731
    base = s.get("url", "").rstrip("/")
    if kind == "jira":
        lines = [{"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in text.split("\n") if line.strip()]
        made = fetch.send(f"{base}/rest/api/3/issue", json.dumps({"fields": {"project": {"key": s["project"]}, "issuetype": {"name": s["type"]}, "summary": title, "description": {"type": "doc", "version": 1, "content": lines}, "labels": ["quantumguard"]}}), basic(s["email"]))
        return f"{base}/browse/{quote(str(made['key']))}"
    if kind == "servicenow":
        made = fetch.send(f"{base}/api/now/table/incident", json.dumps({"short_description": title, "description": text, "category": "security"}), basic(s["user"]))["result"]
        return f"{base}/nav_to.do?uri=incident.do%3Fsys_id%3D{quote(str(made['sys_id']))}"
    made = fetch.send(f"{GITHUB}/repos/{s['repository']}/issues", json.dumps({"title": title, "body": text, "labels": ["quantumguard"]}), {"Authorization": f"Bearer {secret}", "X-GitHub-Api-Version": "2022-11-28"})
    return str(made["html_url"])


def _why(exc: Exception) -> str:
    text = str(exc)
    if "HTTP 401" in text or "HTTP 403" in text:
        return "It refused the credentials."
    if "HTTP 404" in text:
        return "It did not find the address or project."
    return text[:200] if isinstance(exc, BlockedTarget) else f"It did not accept the message ({text[:80]})."


class Connection(BaseModel):
    settings: dict[str, str] = Field(max_length=8)
    secret: str = Field("", max_length=2000)


def _shape(kind: str) -> dict:
    if kind not in FIELDS:
        raise HTTPException(status_code=404, detail="There is no such integration.")
    return FIELDS[kind]


@app.get("/integrations", tags=["Integrations"])
def list_integrations(ctx: dict = Depends(require(Perm.INTEGRATION_MANAGE))):
    with db_cursor() as cur:
        cur.execute("SELECT i.id, i.kind, i.settings, i.enabled, i.last_ok_at, i.last_error, (SELECT COUNT(*) FROM integration_events e WHERE e.integration_id = i.id) AS waiting FROM integrations i WHERE org_id = %s", (ctx["org"]["id"],))
        return {"integrations": [dict(r) for r in cur.fetchall()], "tickets": TICKETS}


@app.post("/integrations/{kind}", tags=["Integrations"])
@limiter.limit("60/hour")
def save_integration(request: Request, kind: str, body: Connection, ctx: dict = Depends(require(Perm.INTEGRATION_MANAGE))):
    not_demo(ctx["user"])
    sessions.need_fresh(ctx["user"])
    shape = _shape(kind)
    for name, pattern in shape.items():
        if not re.fullmatch(pattern, body.settings.get(name, "")):
            raise HTTPException(status_code=400, detail=f"Check the field \"{name}\".")
    settings = {k: body.settings[k] for k in shape}
    if "url" in settings and not settings["url"].startswith("https://") and not fetch.LOCAL:
        raise HTTPException(status_code=400, detail="The address must start with https://")
    org_id = ctx["org"]["id"]
    with db_cursor() as cur:
        cur.execute("SELECT secret, settings FROM integrations WHERE org_id = %s AND kind = %s", (org_id, kind))
        old = cur.fetchone()
        # A stored secret must never travel to a new address that someone types later
        same = old and urlsplit(old["settings"].get("url", "")).netloc == urlsplit(settings.get("url", "")).netloc and old["settings"].get("tenant") == settings.get("tenant")
        if not body.secret.strip() and not same:
            raise HTTPException(status_code=400, detail="Enter the token or password.")
        secret = totp.seal(body.secret.strip()) if body.secret.strip() else old["secret"]
        cur.execute("""INSERT INTO integrations (id, org_id, kind, settings, secret) VALUES (%s, %s, %s, %s, %s)
                       ON CONFLICT (org_id, kind) DO UPDATE SET settings = EXCLUDED.settings, secret = EXCLUDED.secret, enabled = TRUE, last_error = ''""", (str(uuid.uuid4()), org_id, kind, json.dumps(settings), secret))
    audit(request, "integration.save", ctx["user"], org_id, kind)
    return {"message": "Saved. Now send a test."}


@app.delete("/integrations/{kind}", tags=["Integrations"])
def delete_integration(request: Request, kind: str, ctx: dict = Depends(require(Perm.INTEGRATION_MANAGE))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("DELETE FROM integrations WHERE org_id = %s AND kind = %s", (ctx["org"]["id"], kind))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Not connected.")
    audit(request, "integration.delete", ctx["user"], ctx["org"]["id"], kind)
    return {"message": "Removed, with its token."}


def _read(ctx: dict, kind: str) -> dict:
    _shape(kind)
    with db_cursor() as cur:
        cur.execute("SELECT * FROM integrations WHERE org_id = %s AND kind = %s", (ctx["org"]["id"], kind))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Not connected.")
    return dict(row)


def _result(integration_id: str, error: str) -> None:
    with system_cursor() as cur:
        cur.execute("UPDATE integrations SET last_ok_at = CASE WHEN %s = '' THEN NOW() ELSE last_ok_at END, last_error = %s WHERE id = %s", (error, error, integration_id))


@app.post("/integrations/{kind}/test", tags=["Integrations"])
@limiter.limit("30/hour")
def test_integration(request: Request, kind: str, ctx: dict = Depends(require(Perm.INTEGRATION_MANAGE))):
    """Sends one message that is clearly marked as a test. For Jira, ServiceNow and GitHub that is a real ticket."""
    not_demo(ctx["user"])
    row, link = _read(ctx, kind), ""
    try:
        if kind in STREAMS:
            _send(kind, row["settings"], totp.unseal(row["secret"]), [_event(None, None, ctx["org"]["name"])])
        else:
            link = _ticket(kind, row["settings"], totp.unseal(row["secret"]), "Test from QuantumGuard. Please close", "This ticket only shows that the connection works.")
    except (fetch.FetchError, BlockedTarget, KeyError, TypeError) as exc:
        _result(row["id"], _why(exc))
        raise HTTPException(status_code=424, detail=_why(exc))
    _result(row["id"], "")
    return {"message": "It works. A test message was accepted." if not link else "It works. A test ticket was made. Please close it.", "url": link}


@app.post("/estate/work/{rule}/ticket/{kind}", tags=["Integrations"])
@limiter.limit("60/hour")
def make_ticket(request: Request, rule: str, kind: str, ctx: dict = Depends(require(Perm.INTEGRATION_MANAGE))):
    not_demo(ctx["user"])
    if kind not in TICKETS or rule not in estate.RULES:
        raise HTTPException(status_code=404, detail="Not found.")
    row, org_id = _read(ctx, kind), ctx["org"]["id"]
    with db_cursor() as cur:
        work = next((g for g in estate.groups(estate.load(cur, org_id), estate.load_tasks(cur, org_id)) if g["rule"] == rule), None)
    if not work or not work["count"]:
        raise HTTPException(status_code=409, detail="No scan finds this any more.")
    if work["task"] and work["task"]["ticket_url"]:
        raise HTTPException(status_code=409, detail="There is a ticket for this already.")
    places = "\n".join(f"- {p['name']} {p['detail']}".rstrip() for p in work["places"])
    more = f"\nand {work['count'] - len(work['places'])} more" if work["count"] > len(work["places"]) else ""
    text = f"{work['meaning']}\n\nWhat to do: {work['fix']}\n\nFound in {work['count']} places:\n{places}{more}\n\nDetails: {brand.SITE}/app/estate"
    try:
        link = _ticket(kind, row["settings"], totp.unseal(row["secret"]), f"{work['title']} ({work['count']} places)", text)
    except (fetch.FetchError, BlockedTarget, KeyError, TypeError) as exc:
        _result(row["id"], _why(exc))
        raise HTTPException(status_code=424, detail=_why(exc))
    if not link.startswith("https://") and not fetch.LOCAL:
        link = ""
    with db_cursor() as cur:
        cur.execute("INSERT INTO estate_tasks (org_id, rule, most, ticket_url, status) VALUES (%s, %s, %s, %s, 'in_progress') ON CONFLICT (org_id, rule) DO UPDATE SET ticket_url = EXCLUDED.ticket_url", (org_id, rule, work["count"], link))
    _result(row["id"], "")
    audit(request, "integration.ticket", ctx["user"], org_id, f"{kind} {rule}")
    return {"message": "The ticket was made.", "url": link}


def _event(item: dict | None, f: dict | None, org: str) -> dict:
    now = int(datetime.datetime.now().timestamp())
    if item is None:
        return {"time": now, "type": "test", "organization": org, "title": "Test from QuantumGuard", "severity": "LOW"}
    return {"time": now, "type": "finding", "organization": org, "rule": f["rule"], "title": f["title"], "severity": f["severity"], "matters": f["when"], "detail": f["detail"], "place": item["place"], "name": estate.name_of(item), "item_kind": item["kind"], "link": f"{brand.SITE}/app/estate"}


def queue(cur, org_id: str, fresh: list) -> None:
    """New findings for the streams of this organization, stored with the scan so that none is lost."""
    if not fresh:
        return
    cur.execute("SELECT i.id, o.name FROM integrations i JOIN organizations o ON o.id = i.org_id WHERE i.org_id = %s AND i.enabled AND i.kind = ANY(%s)", (org_id, list(STREAMS)))
    for row in cur.fetchall():
        from psycopg2.extras import execute_values
        execute_values(cur, "INSERT INTO integration_events (org_id, integration_id, event) VALUES %s", [(org_id, row["id"], json.dumps(_event(i, f, row["name"]))) for i, f in fresh[:5000]])


def deliver(rounds: int = 60) -> int:
    """Send what is waiting, up to 200 events at a time. Failed ones wait longer each time, then are given up."""
    sent = 0
    for _ in range(rounds):
        with system_cursor() as cur:            # taken by moving next_at, so no lock is held while we talk to others
            cur.execute("SELECT integration_id FROM integration_events WHERE next_at <= NOW() ORDER BY next_at LIMIT 1")
            first = cur.fetchone()
            if not first:
                return sent
            cur.execute("""UPDATE integration_events SET tries = tries + 1, next_at = NOW() + make_interval(mins => 5 * (2 ^ LEAST(tries, 8))::int) WHERE id IN
                           (SELECT id FROM integration_events WHERE integration_id = %s AND next_at <= NOW() ORDER BY id LIMIT 200 FOR UPDATE SKIP LOCKED) RETURNING id, event, tries""", (first["integration_id"],))
            batch = [dict(r) for r in cur.fetchall()]
            cur.execute("SELECT * FROM integrations WHERE id = %s", (first["integration_id"],))
            row = dict(cur.fetchone())
        if not batch:
            return sent
        error = ""
        try:
            _send(row["kind"], row["settings"], totp.unseal(row["secret"]), [b["event"] for b in batch])
            sent += len(batch)
        except Exception as exc:  # noqa: BLE001  another company's server can fail in any way, and must not end our own work
            error = _why(exc)
            logger.warning("integration %s failed: %s", row["kind"], type(exc).__name__)
        with system_cursor() as cur:
            if error:
                cur.execute("DELETE FROM integration_events WHERE id = ANY(%s) AND tries >= %s", ([b["id"] for b in batch], MOST_TRIES))
            else:
                cur.execute("DELETE FROM integration_events WHERE id = ANY(%s)", ([b["id"] for b in batch],))
        _result(row["id"], error)
    return sent
