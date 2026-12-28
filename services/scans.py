"""Saved scans: list, open, compare, delete, e-mail; plus the overview and the inventory."""

from collections import Counter, defaultdict
from itertools import groupby

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

import api
from api import app, audit, db_cursor, db_get_membership, get_current_user, limiter
from core import mailer
from core.rbac import Perm, can
from scanner.cbom import ALGORITHMS, generate_cbom
from services.accounts import need_db, not_demo
from services.store import QUANTUM, compare, complete


def scope(user: dict) -> tuple[str, dict]:
    """SQL condition for the scans this person may see: their private ones, plus their organization's.
    A scan made for an organization belongs to it, so whoever leaves loses it, even if they ran it."""
    org = db_get_membership(user["id"])
    org_id = org["id"] if org and can(org["role"], Perm.SCAN_READ) else None
    return "((s.user_id = %(user)s AND s.org_id IS NULL) OR s.org_id = %(org)s)", {"user": user["id"], "org": org_id}


def get_scan(cur, seen: tuple, scan_id: str) -> dict:
    """`seen` is scope(user), worked out before the cursor is opened: one request, one connection at a time."""
    where, args = seen
    cur.execute(f"SELECT s.*, u.name AS user_name FROM scan_history s LEFT JOIN users u ON u.id = s.user_id WHERE s.id = %(id)s AND {where}", {**args, "id": scan_id})
    row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return dict(row)


def latest(cur, seen: tuple) -> list[dict]:
    """The newest saved report for each target."""
    where, args = seen
    cur.execute(f"""SELECT DISTINCT ON (s.target_key) s.id, s.target, s.target_key, s.scan_type, s.score, s.findings, s.created_at, s.report
                    FROM scan_history s WHERE {where} AND s.report IS NOT NULL ORDER BY s.target_key, s.created_at DESC LIMIT 500""", args)
    return [dict(r) for r in cur.fetchall()]


@app.get("/scans", tags=["Scans"])
def list_scans(user: dict = Depends(get_current_user), limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
               search: str = Query("", max_length=100), kind: str = Query("", max_length=20)):
    need_db()
    where, args = scope(user)
    args.update(limit=limit, offset=offset, search=f"%{search.lower()}%", kind=kind)
    with db_cursor() as cur:
        cur.execute(f"""SELECT s.id, s.target, s.target_key, s.scan_type, s.score, s.findings, s.created_at, s.org_id, u.name AS user_name,
                               s.report IS NOT NULL AS has_report, s.report->>'grade' AS grade,
                               CASE WHEN s.report->>'type' = 'code' THEN COALESCE((s.report->'coverage'->>'complete')::boolean, FALSE) END AS complete, COUNT(*) OVER () AS total
                        FROM scan_history s LEFT JOIN users u ON u.id = s.user_id
                        WHERE {where} AND lower(s.target) LIKE %(search)s AND (%(kind)s = '' OR s.scan_type = %(kind)s)
                        ORDER BY s.created_at DESC LIMIT %(limit)s OFFSET %(offset)s""", args)
        rows = [dict(r) for r in cur.fetchall()]
    total = rows[0]["total"] if rows else 0
    for row in rows:
        del row["total"]
    return {"scans": rows, "total": total}


@app.get("/scans/{scan_id}", tags=["Scans"])
def read_scan(scan_id: str, user: dict = Depends(get_current_user)):
    need_db()
    seen = scope(user)
    with db_cursor() as cur:
        scan = get_scan(cur, seen, scan_id)
        where, args = seen
        cur.execute(f"""SELECT s.id, s.score, s.created_at FROM scan_history s WHERE {where} AND s.target_key = %(key)s
                        AND s.report IS NOT NULL AND s.id <> %(id)s ORDER BY s.created_at DESC LIMIT 20""", {**args, "key": scan["target_key"], "id": scan_id})
        others = [dict(r) for r in cur.fetchall()]
    return {**scan, "other_scans": others}


@app.get("/scans/{scan_id}/compare/{older_id}", tags=["Scans"])
def compare_scans(scan_id: str, older_id: str, user: dict = Depends(get_current_user)):
    need_db()
    seen = scope(user)
    with db_cursor() as cur:
        new, old = get_scan(cur, seen, scan_id), get_scan(cur, seen, older_id)
    if not new["report"] or not old["report"]:
        raise HTTPException(status_code=409, detail="One of these scans was made before reports were saved, so it cannot be compared.")
    if new["target_key"] != old["target_key"]:
        raise HTTPException(status_code=400, detail="Choose two scans of the same target.")
    head = lambda s: {k: s[k] for k in ("id", "target", "score", "created_at")} | {"complete": s["report"]["type"] == "tls" or bool((s["report"].get("coverage") or {}).get("complete"))}  # noqa: E731
    return {"new": head(new), "old": head(old), **compare(old["report"], new["report"])}


@app.get("/scans/{scan_id}/cbom", tags=["Scans"])
def scan_cbom(scan_id: str, user: dict = Depends(get_current_user)):
    need_db()
    seen = scope(user)
    with db_cursor() as cur:
        scan = get_scan(cur, seen, scan_id)
    report = scan["report"]
    if not report or report["type"] != "code":
        raise HTTPException(status_code=409, detail="A CBOM can be made from a saved code scan.")
    return generate_cbom(report["findings"], repo=scan["target"], score=scan["score"], readiness=report.get("readiness"),
                         accepted=report.get("accepted"), coverage={**(report.get("coverage") or {}), "complete": complete(report)})


@app.delete("/scans/{scan_id}", tags=["Scans"])
@limiter.limit("60/hour")
def delete_scan(request: Request, scan_id: str, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user)
    seen, org = scope(user), db_get_membership(user["id"])
    with db_cursor() as cur:
        scan = get_scan(cur, seen, scan_id)
        if scan["user_id"] != user["id"] and not (org and org["id"] == scan["org_id"] and can(org["role"], Perm.MEMBER_REMOVE)):
            raise HTTPException(status_code=403, detail="Only the person who ran it, or an admin, can delete this scan.")
        cur.execute("DELETE FROM scan_history WHERE id = %s", (scan_id,))
    audit(request, "scan.delete", user, scan["org_id"], f"scan:{scan_id}")
    return {"message": "Scan deleted."}


@app.post("/scans/{scan_id}/email", tags=["Scans"])
@limiter.limit("10/hour")
def email_scan(request: Request, scan_id: str, user: dict = Depends(get_current_user)):
    """Send a summary to the signed-in person's own confirmed address, never to an address they type."""
    need_db(), not_demo(user)
    if not mailer.configured():
        raise HTTPException(status_code=503, detail="E-mail is not set up yet. Download the report instead.")
    if not user.get("email_verified_at"):
        raise HTTPException(status_code=403, detail="Confirm your e-mail address first.")
    seen = scope(user)
    with db_cursor() as cur:
        scan = get_scan(cur, seen, scan_id)
    counts = Counter(f["vulnerability"] for f in (scan["report"] or {}).get("findings", []) if f.get("confidence") != "LOW")
    lines = [f"Target: {scan['target']}", f"Score: {scan['score']} out of 100. A high score means few rules matched; it is not proof of safety.",
             "Found: " + (", ".join(f"{name} ({n})" for name, n in counts.most_common(12)) or "no high or medium confidence matches") + "."]
    if not mailer.send(user["email"], f"Scan report: {scan['target']}", lines, ("Open the report", f"{mailer.SITE}/app/scans/{scan_id}")):
        raise HTTPException(status_code=503, detail="The message could not be sent. Please try again later.")
    audit(request, "scan.email", user, scan["org_id"], f"scan:{scan_id}")
    return {"message": f"Sent to {user['email']}."}


def _real(report: dict) -> list:
    return [f for f in report.get("findings", []) if f.get("confidence") != "LOW" and not f.get("is_library_file")]


@app.get("/overview", tags=["Scans"])
def overview(user: dict = Depends(get_current_user)):
    need_db()
    org = db_get_membership(user["id"])
    seen = scope(user)
    with db_cursor() as cur:
        rows = latest(cur, seen)
        where, args = seen
        cur.execute(f"""SELECT date_trunc('day', s.created_at)::date AS day, ROUND(AVG(s.score))::int AS score, COUNT(*) AS scans FROM scan_history s
                        WHERE {where} AND s.scan_type <> 'tls' AND s.created_at > NOW() - INTERVAL '90 days' GROUP BY 1 ORDER BY 1""", args)
        trend = [dict(r) for r in cur.fetchall()]
        monitored, tasks = {"total": 0, "verified": 0, "scheduled": 0}, {}
        if org:
            cur.execute("""SELECT COUNT(*) AS total, COUNT(verified_at) AS verified, COUNT(*) FILTER (WHERE schedule <> 'off') AS scheduled
                           FROM assets WHERE org_id = %s""", (org["id"],))
            monitored = dict(cur.fetchone())
            cur.execute("SELECT status, COUNT(*) AS n FROM plan_tasks WHERE org_id = %s GROUP BY status", (org["id"],))
            tasks = {r["status"]: r["n"] for r in cur.fetchall()}
    code = [r for r in rows if r["report"]["type"] == "code"]
    tls = [r for r in rows if r["report"]["type"] == "tls"]
    algorithms, found = Counter(f["vulnerability"] for r in code for f in _real(r["report"])), defaultdict(list)
    for r in code:
        for name, uses in groupby(sorted(_real(r["report"]), key=lambda f: f["vulnerability"]), key=lambda f: f["vulnerability"]):
            uses = list(uses)
            found[name].append({"scan_id": r["id"], "target": r["target"], "uses": len(uses), "places": [{"file": f["file"], "line": f["line"]} for f in uses[:5]]})
    return {
        "repositories": sorted(({k: r[k] for k in ("id", "target", "score", "created_at")} | {"quantum": sum(f["vulnerability"] in QUANTUM for f in _real(r["report"])), "findings": len(_real(r["report"])), "complete": complete(r["report"])} for r in code), key=lambda r: r["score"]),
        "domains": sorted(({k: r[k] for k in ("id", "target", "score", "created_at")} | {"grade": r["report"]["grade"], "pqc": r["report"]["pqc_key_exchange_status"], "group": r["report"].get("pqc_group"),
                           "certificate_days": (r["report"].get("certificate") or {}).get("days_until_expiry")} for r in tls), key=lambda r: r["score"]),
        "algorithms": [{"name": n, "count": c, "quantum": n in QUANTUM, "targets": sorted(found[n], key=lambda t: -t["uses"])[:50]} for n, c in algorithms.most_common()],
        "trend": trend, "assets": monitored, "tasks": tasks,
    }


@app.get("/inventory", tags=["Scans"])
def inventory(user: dict = Depends(get_current_user)):
    """Every algorithm in the newest scan of each target, both to replace and acceptable."""
    need_db()
    seen = scope(user)
    with db_cursor() as cur:
        rows = latest(cur, seen)
    table: dict[str, dict] = {}

    def add(name, status, standard, replacement, row, uses, places):
        entry = table.setdefault(name, {"name": name, "status": status, "standard": standard, "replacement": replacement, "uses": 0, "targets": []})
        entry["uses"] += uses
        entry["targets"].append({"scan_id": row["id"], "target": row["target"], "uses": uses, "places": places[:20]})

    for row in rows:
        report = row["report"]
        if report["type"] == "tls":
            group, cert = report.get("pqc_group"), report.get("certificate") or {}
            status = report["pqc_key_exchange_status"]
            if status == "negotiated":
                add(f"{group} key exchange, verified", "approved", "FIPS 203", "", row, 1, [])
            elif group:             # "capable", or "supported" in reports from before the two were told apart
                add(f"{group} key exchange, offered but not verified", "unknown", "", "Confirm with a completed connection", row, 1, [])
            else:
                add("Classical TLS key exchange", "replace_2030" if status == "not_supported" else "unknown", "", "X25519MLKEM768", row, 1, [])
            if cert.get("public_key"):
                add(f"Certificate key: {cert['public_key']}", "replace_2030" if cert.get("quantum_vulnerable") else "unknown", "", "ML-DSA when your CA offers it" if cert.get("quantum_vulnerable") else "", row, 1, [])
            continue
        grouped = defaultdict(list)
        for f in _real(report):
            grouped[f["vulnerability"]].append({"file": f["file"], "line": f["line"]})
        for name, places in grouped.items():
            if name in ALGORITHMS:
                label, *_, replacement = ALGORITHMS[name]
                add(label, "replace_2030" if name in QUANTUM - {"WEAK_KEY_SIZE"} else "replace_now", "", replacement, row, len(places), places)
        for entry in report.get("accepted", []):
            add(entry["name"], "acceptable", entry["standard"], "", row, entry["count"], entry["places"])
        for family, details in ((report.get("readiness") or {}).get("algorithms") or {}).items():
            if details.get("evidence"):
                add(family, "approved", details["standard"], "", row, len(details["evidence"]), details["evidence"])
    order = ["replace_now", "replace_2030", "unknown", "acceptable", "approved"]
    return {"algorithms": sorted(table.values(), key=lambda e: (order.index(e["status"]), -e["uses"])), "targets": len(rows),
            "incomplete": sorted(r["target"] for r in rows if r["report"]["type"] == "code" and not complete(r["report"])),
            "note": "From the newest scan of each target. Uses our rules do not recognise are not listed."}
