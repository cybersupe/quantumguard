"""Assets you have proved you control, scheduled checks on them, and alerts."""

import hmac
import logging
import os
import secrets
import threading
import uuid

import requests
from fastapi import Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

import api
from api import app, audit, db_cursor, system_cursor, get_current_user, limiter, require
from core import mailer
from core.netguard import BlockedTarget, normalize_domain, parse_github_url
from core.rbac import Perm
from services.accounts import need_db, need_verified, not_demo
from services.billing import plan_of
from services.store import code_report, compare, complete, dumps, target_key, tls_report

logger = logging.getLogger("quantumguard")
EVERY = {"daily": "1 day", "weekly": "7 days"}
VERIFY_FILE = ".quantumguard-verify"


class AssetBody(BaseModel):
    kind: str = Field(pattern="^(domain|repository)$")
    target: str = Field(min_length=3, max_length=300)
    name: str = Field("", max_length=100)
    importance: str = Field("normal", pattern="^(low|normal|high)$")

class AssetChange(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=100)
    importance: str | None = Field(None, pattern="^(low|normal|high)$")
    schedule: str | None = Field(None, pattern="^(off|daily|weekly)$")


def _normal(kind: str, target: str) -> str:
    try:
        if kind == "domain":
            return normalize_domain(target)
        if not target.startswith("http"):
            target = f"https://github.com/{target.removeprefix('github.com/')}"
        return "/".join(parse_github_url(target)).lower()
    except BlockedTarget as exc:
        raise HTTPException(status_code=400, detail=api.friendly_error(str(exc)))


def _asset(cur, org_id: str, asset_id: str) -> dict:
    cur.execute("SELECT * FROM assets WHERE id = %s AND org_id = %s FOR UPDATE", (asset_id, org_id))
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Asset not found.")
    return dict(row)


@app.get("/assets", tags=["Assets"])
def list_assets(ctx: dict = Depends(require(Perm.SCAN_READ))):
    with db_cursor() as cur:
        cur.execute("""
            SELECT a.*, s.id AS scan_id, s.score, s.findings, s.created_at AS scanned_at, s.report->>'grade' AS grade,
                   (s.report->'certificate'->>'days_until_expiry')::int AS certificate_days
            FROM assets a LEFT JOIN LATERAL (
                SELECT * FROM scan_history h WHERE h.org_id = a.org_id AND h.target_key = a.kind || ':' || a.target AND h.report IS NOT NULL
                ORDER BY h.created_at DESC LIMIT 1) s ON TRUE
            WHERE a.org_id = %s ORDER BY a.kind, a.name""", (ctx["org"]["id"],))
        return {"assets": [dict(r) for r in cur.fetchall()], "limit": plan_of(ctx["org"])["assets"], "verify_file": VERIFY_FILE}


@app.post("/assets", tags=["Assets"], status_code=201)
@limiter.limit("60/hour")
def add_asset(request: Request, body: AssetBody, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    target, asset_id, org_id = _normal(body.kind, body.target), str(uuid.uuid4()), ctx["org"]["id"]
    with db_cursor() as cur:
        cur.execute("SELECT id FROM organizations WHERE id = %s FOR UPDATE", (org_id,))
        cur.execute("SELECT COUNT(*) AS n FROM assets WHERE org_id = %s", (org_id,))
        most = plan_of(ctx["org"])["assets"]
        if cur.fetchone()["n"] >= most:
            raise HTTPException(status_code=409, detail=f"You have reached the limit of {most} assets.")
        cur.execute("""INSERT INTO assets (id, org_id, kind, target, name, importance, verify_token, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (org_id, kind, target) DO NOTHING RETURNING *""",
                    (asset_id, org_id, body.kind, target, body.name.strip() or target, body.importance, "qg-" + secrets.token_hex(16), ctx["user"]["id"]))
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=409, detail="That asset is already on your list.")
    audit(request, "asset.add", ctx["user"], org_id, f"{body.kind}:{target}")
    return dict(row)


def _dns_txt(name: str) -> list[str]:
    for url in ("https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"):
        try:
            answer = requests.get(url, params={"name": name, "type": "TXT"}, headers={"Accept": "application/dns-json"}, timeout=10).json()
            return [a["data"].replace('" "', "").strip('"') for a in answer.get("Answer", []) if a.get("type") == 16]
        except (requests.RequestException, ValueError, KeyError):
            continue
    raise HTTPException(status_code=424, detail="We could not look up DNS just now. Please try again.")


def _repo_file(target: str) -> str:
    try:
        answer = requests.get(f"https://raw.githubusercontent.com/{target}/HEAD/{VERIFY_FILE}", timeout=10, allow_redirects=False, stream=True)
        return answer.raw.read(200, decode_content=True).decode("utf-8", "ignore") if answer.status_code == 200 else ""
    except requests.RequestException:
        raise HTTPException(status_code=424, detail="We could not reach GitHub just now. Please try again.")


@app.post("/assets/{asset_id}/verify", tags=["Assets"])
@limiter.limit("30/hour")
def verify_asset(request: Request, asset_id: str, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        asset = _asset(cur, ctx["org"]["id"], asset_id)
    if asset["kind"] == "domain":
        proved = any(hmac.compare_digest(v.strip().encode(), asset["verify_token"].encode()) for v in _dns_txt(f"_quantumguard.{asset['target']}"))
        hint = f"We did not find the TXT record at _quantumguard.{asset['target']} yet. DNS changes can take up to an hour."
    else:
        proved = asset["verify_token"] in _repo_file(asset["target"]).split()
        hint = f"We did not find {VERIFY_FILE} with this code on the default branch. Private repositories cannot be monitored yet."
    if not proved:
        raise HTTPException(status_code=409, detail=hint)
    with db_cursor() as cur:
        cur.execute("UPDATE assets SET verified_at = COALESCE(verified_at, NOW()) WHERE id = %s", (asset_id,))
    audit(request, "asset.verify", ctx["user"], ctx["org"]["id"], f"{asset['kind']}:{asset['target']}")
    return {"message": f"{asset['name']} is verified. You can now schedule checks."}


@app.patch("/assets/{asset_id}", tags=["Assets"])
@limiter.limit("60/hour")
def change_asset(request: Request, asset_id: str, body: AssetChange, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        asset = _asset(cur, ctx["org"]["id"], asset_id)
        if body.schedule and body.schedule != "off":
            need_verified(ctx["user"])
            if not asset["verified_at"]:
                raise HTTPException(status_code=409, detail="Prove that you control this asset before scheduling checks.")
        cur.execute("""UPDATE assets SET name = COALESCE(%s, name), importance = COALESCE(%s, importance), schedule = COALESCE(%s, schedule),
                              next_run_at = CASE WHEN %s IS NULL THEN next_run_at WHEN %s = 'off' THEN NULL ELSE NOW() END WHERE id = %s""",
                    (body.name, body.importance, body.schedule, body.schedule, body.schedule, asset_id))
    audit(request, "asset.change", ctx["user"], ctx["org"]["id"], f"{asset['kind']}:{asset['target']}" + (f" schedule:{body.schedule}" if body.schedule else ""))
    return {"message": "Saved."}


@app.delete("/assets/{asset_id}", tags=["Assets"])
@limiter.limit("60/hour")
def delete_asset(request: Request, asset_id: str, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        asset = _asset(cur, ctx["org"]["id"], asset_id)
        cur.execute("DELETE FROM assets WHERE id = %s", (asset_id,))
    audit(request, "asset.delete", ctx["user"], ctx["org"]["id"], f"{asset['kind']}:{asset['target']}")
    return {"message": f"{asset['name']} is removed. Its past scans are kept."}


# ── Scheduled checks ─────────────────────────────────────────

def _alerts(asset: dict, old: dict | None, new: dict) -> list[tuple[str, str, str]]:
    out = []
    if new["type"] == "tls":
        days = (new.get("certificate") or {}).get("days_until_expiry")
        before = ((old or {}).get("certificate") or {}).get("days_until_expiry", 999)
        for limit in (3, 7, 14, 30):
            if days is not None and days <= limit:
                if before is None or before > limit:
                    out.append(("certificate", f"Certificate for {asset['target']} expires in {days} days", "Renew it before it expires, or visitors will see a warning."))
                break
        if old:
            changed = compare(old, new)["changes"]
            if changed:
                out.append(("tls", f"TLS settings changed on {asset['target']}", "; ".join(f"{c['field']}: {c['before']} to {c['after']}" for c in changed)))
    elif old and old.get("rules") != new.get("rules"):
        out.append(("rules", f"Detection rules changed for {asset['target']}", "This scan used newer rules, so it is not compared with the last one. Open the report to review it."))
    elif old:
        added = [f for f in compare(old, new)["added"] if f.get("confidence") != "LOW" and not f.get("is_test_file")]
        if added:
            names = ", ".join(sorted({f["vulnerability"] for f in added}))
            out.append(("findings", f"{len(added)} new finding{'s' if len(added) != 1 else ''} in {asset['target']}", f"Found: {names}."))
        if complete(old) and not complete(new):
            out.append(("coverage", f"The check of {asset['target']} was not complete", "Some files were not read, so problems in them would not be noticed. The report lists them."))
    return out


def _check(asset: dict) -> None:
    kind = "tls" if asset["kind"] == "domain" else "github"
    if kind == "tls":
        result = api._analyze_tls_domain(asset["target"])
        report, score, count = tls_report(result), result["tls_score"], len(result["issues"])
    else:
        result, accepted = api.scan_repository(f"https://github.com/{asset['target']}")
        report, score, count = code_report(result, accepted), result["quantum_readiness_score"], result["total_findings"]
    key, scan_id = target_key(kind, asset["target"]), str(uuid.uuid4())
    with system_cursor() as cur:
        cur.execute("SELECT report FROM scan_history WHERE org_id = %s AND target_key = %s AND report IS NOT NULL ORDER BY created_at DESC LIMIT 1", (asset["org_id"], key))
        previous = cur.fetchone()
        cur.execute("""INSERT INTO scan_history (id, user_email, target, score, findings, scan_type, org_id, target_key, asset_id, report)
                       VALUES (%s, 'monitoring', %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (scan_id, asset["target"], score, count, kind, asset["org_id"], key, asset["id"], dumps(report)))
        cur.execute("UPDATE assets SET last_error = NULL WHERE id = %s", (asset["id"],))
        alerts = _alerts(asset, previous["report"] if previous else None, report)
        for name, title, text in alerts:
            cur.execute("INSERT INTO notifications (org_id, kind, title, body, link) VALUES (%s, %s, %s, %s, %s)", (asset["org_id"], name, title, text, f"/app/scans/{scan_id}"))
        cur.execute("""SELECT DISTINCT u.email FROM users u LEFT JOIN org_members m ON m.user_id = u.id AND m.org_id = %(o)s
                       LEFT JOIN organizations o ON o.owner_id = u.id AND o.id = %(o)s
                       WHERE (o.id IS NOT NULL OR m.role = 'admin') AND u.email_alerts AND u.email_verified_at IS NOT NULL AND NOT u.is_demo""", {"o": asset["org_id"]})
        people = [r["email"] for r in cur.fetchall()] if alerts else []
    for email in people:
        for _, title, text in alerts:
            mailer.send(email, title, [text, "You can turn these messages off in Settings."], ("Open the report", f"{mailer.SITE}/app/scans/{scan_id}"))


def run_due(limit: int = 5) -> int:
    """Check the assets that are due. Safe on several servers: each row is claimed once."""
    done = 0
    while done < limit:
        with system_cursor() as cur:
            cur.execute("""UPDATE assets SET next_run_at = NOW() + CASE schedule WHEN 'daily' THEN INTERVAL '1 day' ELSE INTERVAL '7 days' END
                           WHERE id = (SELECT id FROM assets WHERE schedule <> 'off' AND verified_at IS NOT NULL AND next_run_at <= NOW()
                                       ORDER BY next_run_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING *""")
            asset = cur.fetchone()
        if not asset:
            break
        done += 1
        try:
            _check(dict(asset))
        except Exception as exc:
            message = api.friendly_error(str(getattr(exc, "detail", exc))) if isinstance(exc, (HTTPException, BlockedTarget, api.TLSCheckError)) else "The check failed. We will try again next time."
            logger.warning("monitor check failed: %s", type(exc).__name__)
            with system_cursor() as cur:
                cur.execute("UPDATE assets SET last_error = %s WHERE id = %s", (message[:300], asset["id"]))
    return done


def remind_accepted() -> None:
    """An accepted risk is accepted only until its date. Then say so, once."""
    with system_cursor() as cur:
        cur.execute("""WITH due AS (UPDATE plan_tasks SET accept_alerted = TRUE WHERE status = 'accepted' AND NOT accept_alerted AND accept_until < CURRENT_DATE RETURNING org_id, target, algorithm)
                       INSERT INTO notifications (org_id, kind, title, body, link)
                       SELECT org_id, 'risk', 'Accepted risk to review: ' || algorithm, 'The review date for ' || target || ' has passed. Accept it again or plan the work.', '/app/plan?show=done' FROM due""")


def tidy() -> None:
    from services import collectors, estate, integrations, risk
    remind_accepted(), risk.send_due(), collectors.tidy(), estate.tidy(), integrations.deliver()
    days = int(os.getenv("SCAN_RETENTION_DAYS", "365"))
    with system_cursor() as cur:
        cur.execute("DELETE FROM scan_history WHERE created_at < NOW() - make_interval(days => %s)", (days,))
        cur.execute("DELETE FROM sessions WHERE COALESCE(ended_at, expires_at) < NOW() - INTERVAL '30 days'")
        cur.execute("DELETE FROM auth_failures WHERE since < NOW() - INTERVAL '1 day'")
        cur.execute("DELETE FROM rate_limits WHERE expires_at < NOW()")
        cur.execute("DELETE FROM email_tokens WHERE expires_at < NOW() - INTERVAL '7 days'")
        cur.execute("DELETE FROM notifications WHERE created_at < NOW() - INTERVAL '180 days'")


@app.post("/internal/monitor", tags=["Internal"], include_in_schema=False)
@limiter.limit("30/hour")
def monitor_now(request: Request, x_monitor_key: str = Header("")):
    """Called on a timer from outside, because the free server sleeps when nobody visits."""
    key = os.getenv("MONITOR_KEY", "")
    if len(key) < 32 or not hmac.compare_digest(x_monitor_key.encode(), key.encode()):
        raise HTTPException(status_code=404, detail="Not Found")
    need_db()
    checked = run_due(10)
    tidy()
    return {"checked": checked}


_stop = threading.Event()


def _loop() -> None:
    while not _stop.wait(3600):        # checks are daily or weekly; let the database sleep in between
        try:
            run_due()
            tidy()          # also here, so old data goes even when no outside timer is set up
        except Exception as exc:
            logger.error("monitor loop: %s", type(exc).__name__)


@app.on_event("startup")
def start_monitor() -> None:
    if api.db_pool is not None and os.getenv("MONITOR_IN_PROCESS", "true") == "true" and api.ENVIRONMENT != "test":
        _stop.clear()
        threading.Thread(target=_loop, daemon=True, name="monitor").start()


# ── Notifications ────────────────────────────────────────────

@app.get("/notifications", tags=["Assets"])
def notifications(user: dict = Depends(get_current_user)):
    need_db()
    org = api.db_get_membership(user["id"])
    if not org:
        return {"notifications": [], "unread": 0}
    with db_cursor() as cur:
        cur.execute("""SELECT n.*, n.id > COALESCE((SELECT last_id FROM notification_reads WHERE user_id = %s), 0) AS unread
                       FROM notifications n WHERE org_id = %s ORDER BY id DESC LIMIT 50""", (user["id"], org["id"]))
        rows = [dict(r) for r in cur.fetchall()]
    return {"notifications": rows, "unread": sum(r["unread"] for r in rows)}


@app.post("/notifications/read", tags=["Assets"])
def mark_read(user: dict = Depends(get_current_user)):
    need_db()
    org = api.db_get_membership(user["id"])
    if org:
        with db_cursor() as cur:
            cur.execute("""INSERT INTO notification_reads (user_id, last_id) SELECT %s, COALESCE(MAX(id), 0) FROM notifications WHERE org_id = %s
                           ON CONFLICT (user_id) DO UPDATE SET last_id = GREATEST(notification_reads.last_id, EXCLUDED.last_id)""", (user["id"], org["id"]))
    return {"message": "Marked as read."}
