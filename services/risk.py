"""The risk report for an organization. Every number comes from saved scans, assets and tasks."""

import datetime
from collections import Counter

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, Field

from api import app, db_cursor, limiter, require, system_cursor
from core import mailer
from core.rbac import Perm
from services import accounts
from services.scans import _real
from services.store import QUANTUM, complete

DAYS = 90


class Mail(BaseModel):
    every: str = Field(pattern="^(never|week|month)$")


@app.get("/risk-report", tags=["Reports"])
def risk_report(ctx: dict = Depends(require(Perm.SCAN_READ))):
    with db_cursor() as cur:
        cur.execute("SELECT every FROM report_mails WHERE org_id = %s AND user_id = %s", (ctx["org"]["id"], ctx["user"]["id"]))
        row = cur.fetchone()
    can = mailer.configured() and bool(ctx["user"].get("email_verified_at")) and not ctx["user"].get("is_demo")
    return {**build(ctx["org"]), "mail": {"possible": can, "every": row["every"] if row else "never"}}


@app.post("/risk-report/mail", tags=["Reports"])
@limiter.limit("30/hour")
def set_mail(request: Request, body: Mail, ctx: dict = Depends(require(Perm.SCAN_READ))):
    org, user = ctx["org"], ctx["user"]
    accounts.not_demo(user), accounts.need_verified(user)
    if body.every != "never" and not mailer.configured():
        raise HTTPException(status_code=503, detail="We cannot send e-mail yet.")
    with db_cursor() as cur:
        if body.every == "never":
            cur.execute("DELETE FROM report_mails WHERE org_id = %s AND user_id = %s", (org["id"], user["id"]))
        else:
            cur.execute("""INSERT INTO report_mails (org_id, user_id, every, next_at) VALUES (%s, %s, %s, NOW() + ('1 ' || %s)::interval)
                           ON CONFLICT (org_id, user_id) DO UPDATE SET every = EXCLUDED.every, next_at = EXCLUDED.next_at""", (org["id"], user["id"], body.every, body.every))
    return {"message": "You will not get this report by e-mail." if body.every == "never" else f"The first report comes in one {body.every}."}


def _lines(d: dict) -> list[str]:
    t, many = d["totals"], lambda n, one: f"{n} {one}{'' if n == 1 else 's'}"
    out = [f"Newest scans of {many(t['projects'], 'project')} and {many(t['domains'], 'domain')}.", f"To fix now: {t['weak']}. To replace by the end of 2030: {t['quantum']}."]
    for p in d["projects"]:
        if p["before"] and (p["weak"], p["quantum"]) != (p["before"]["weak"], p["before"]["quantum"]) and len(out) < 12:
            out.append(f"{p['target']}: to fix now {p['before']['weak']} before, {p['weak']} today. To replace later {p['before']['quantum']} before, {p['quantum']} today.")
    partly = sum(not p["complete"] for p in d["projects"])
    if partly:
        out.append(f"{many(partly, 'project')} could not be read completely, so there may be more.")
    if d["tasks"]["overdue"]:
        out.append(f"{many(len(d['tasks']['overdue']), 'task')} overdue.")
    review = sum(a["review_now"] for a in d["accepted"])
    if review:
        out.append(f"{many(review, 'accepted risk')} to review again.")
    return [*out, "This is not a security audit. To stop these messages, choose \"Never\" on the Report page."]


def send_due(limit: int = 20) -> int:
    """Mail the reports that are due. Safe on several servers. Whoever left the organization gets nothing."""
    sent = 0
    while mailer.configured() and sent < limit:
        with system_cursor() as cur:
            cur.execute("""UPDATE report_mails SET next_at = NOW() + ('1 ' || every)::interval
                           WHERE (org_id, user_id) = (SELECT org_id, user_id FROM report_mails WHERE next_at <= NOW() ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING *""")
            row = cur.fetchone()
            if not row:
                break
            cur.execute("""SELECT o.id, o.name, u.email FROM organizations o JOIN users u ON u.id = %s AND u.email_verified_at IS NOT NULL AND NOT u.is_demo
                           WHERE o.id = %s AND (o.owner_id = u.id OR EXISTS (SELECT 1 FROM org_members m WHERE m.org_id = o.id AND m.user_id = u.id))""", (row["user_id"], row["org_id"]))
            who = cur.fetchone()
            if not who:
                cur.execute("DELETE FROM report_mails WHERE org_id = %s AND user_id = %s", (row["org_id"], row["user_id"]))
                continue
        report = build(dict(who), system_cursor)
        if report["projects"] or report["domains"]:
            mailer.send(who["email"], f"Risk report for {who['name']}", _lines(report), ("Open the report", f"{mailer.SITE}/app/report"))
        sent += 1
    return sent


def build(org: dict, cursor=db_cursor) -> dict:
    today = datetime.datetime.now(datetime.timezone.utc).date()
    with cursor() as cur:
        cur.execute("""SELECT DISTINCT ON (target_key) id, target, target_key, score, created_at, report FROM scan_history
                       WHERE org_id = %s AND report IS NOT NULL ORDER BY target_key, created_at DESC LIMIT 500""", (org["id"],))
        newest = [dict(r) for r in cur.fetchall()]
        # The oldest scan in the period, to show the change since then
        cur.execute("""SELECT DISTINCT ON (target_key) id, target_key, score, created_at, report FROM scan_history
                       WHERE org_id = %s AND report IS NOT NULL AND created_at > NOW() - make_interval(days => %s) ORDER BY target_key, created_at LIMIT 500""", (org["id"], DAYS))
        first = {r["target_key"]: dict(r) for r in cur.fetchall()}
        cur.execute("SELECT kind || ':' || target AS key, name, importance, schedule <> 'off' AS scheduled FROM assets WHERE org_id = %s", (org["id"],))
        assets = {r["key"]: dict(r) for r in cur.fetchall()}
        cur.execute("""SELECT t.id, t.target, t.target_key, t.algorithm, t.status, t.due_on, t.accept_reason, t.accept_until, t.accepted_at, o.name AS owner_name, a.name AS accepted_by
                       FROM plan_tasks t LEFT JOIN users o ON o.id = t.owner_id LEFT JOIN users a ON a.id = t.accepted_by WHERE t.org_id = %s ORDER BY t.due_on NULLS LAST, t.target""", (org["id"],))
        tasks = [dict(r) for r in cur.fetchall()]

    def counts(report: dict) -> dict:
        found = Counter(f["vulnerability"] in QUANTUM for f in _real(report))
        return {"weak": found[False], "quantum": found[True]}

    rank = {"high": 0, "normal": 1, "low": 2}
    code, domains = [], []
    for row in newest:
        report, asset, old = row["report"], assets.get(row["target_key"]), first.get(row["target_key"])
        head = {"scan_id": row["id"], "target": row["target"], "scanned_at": row["created_at"], "importance": asset["importance"] if asset else None, "scheduled": bool(asset and asset["scheduled"])}
        if report["type"] == "tls":
            cert = report.get("certificate") or {}
            domains.append({**head, "grade": report.get("grade"), "pqc": report["pqc_key_exchange_status"], "certificate_days": (datetime.timedelta(days=cert["days_until_expiry"]) + row["created_at"].date() - today).days if cert.get("days_until_expiry") is not None else None})
            continue
        # A change is only honest when both scans read everything with the same rules
        fair = old and old["id"] != row["id"] and complete(old["report"]) and complete(report) and old["report"].get("rules") == report.get("rules")
        code.append({**head, "score": row["score"], "complete": complete(report), **counts(report), "before": {**counts(old["report"]), "at": old["created_at"]} if fair else None})
    code.sort(key=lambda r: (rank[r["importance"] or "normal"], -r["weak"], -r["quantum"], r["target"]))
    domains.sort(key=lambda r: (rank[r["importance"] or "normal"], r["pqc"] == "negotiated", r["target"]))
    unfinished = [t for t in tasks if t["status"] in ("open", "in_progress")]
    pick = lambda t, *more: {k: t[k] for k in ("id", "target", "algorithm", *more)}  # noqa: E731
    return {
        "organization": org["name"], "made_at": datetime.datetime.now(datetime.timezone.utc), "days": DAYS,
        "totals": {"weak": sum(r["weak"] for r in code), "quantum": sum(r["quantum"] for r in code), "projects": len(code), "domains": len(domains), "verified": sum(r["pqc"] == "negotiated" for r in domains)},
        "projects": code, "domains": domains,
        "tasks": {"total": len(tasks), "done": sum(t["status"] == "done" for t in tasks), "unfinished": len(unfinished), "no_owner": sum(not t["owner_name"] for t in unfinished), "no_date": sum(not t["due_on"] for t in unfinished),
                  "overdue": [pick(t, "due_on", "owner_name") for t in unfinished if t["due_on"] and t["due_on"] < today]},
        "accepted": [{**pick(t, "accept_reason", "accept_until", "accepted_by", "accepted_at"), "review_now": not t["accept_until"] or t["accept_until"] < today} for t in tasks if t["status"] == "accepted"],
    }
