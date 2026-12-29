"""The risk report for an organization. Every number comes from saved scans, assets and tasks."""

import datetime
from collections import Counter

from fastapi import Depends

from api import app, db_cursor, require
from core.rbac import Perm
from services.scans import _real
from services.store import QUANTUM, complete

DAYS = 90


@app.get("/risk-report", tags=["Reports"])
def risk_report(ctx: dict = Depends(require(Perm.SCAN_READ))):
    org, today = ctx["org"], datetime.datetime.now(datetime.timezone.utc).date()
    with db_cursor() as cur:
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
