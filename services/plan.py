"""Migration plan: one task per algorithm per target, kept in step with the newest scan."""

import datetime
import uuid

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

import api
from api import app, audit, db_cursor, limiter, require
from core.rbac import Perm, can
from services.accounts import not_demo
from services.scans import _real, get_scan, scope
from services.store import QUANTUM, complete


class TaskChange(BaseModel):
    status: str | None = Field(None, pattern="^(open|in_progress|done|accepted)$")
    owner_email: str | None = Field(None, max_length=254)
    due_on: datetime.date | None = None
    clear_due: bool = False
    note: str | None = Field(None, max_length=2000)
    accept_reason: str | None = Field(None, max_length=1000)
    accept_until: datetime.date | None = None


@app.get("/plan", tags=["Plan"])
def read_plan(ctx: dict = Depends(require(Perm.SCAN_READ))):
    with db_cursor() as cur:
        cur.execute("""SELECT t.*, u.email AS owner_email, u.name AS owner_name, b.name AS accepted_by_name, s.id AS scan_id, s.created_at AS scanned_at, s.report->'findings' AS found,
                              s.report->'coverage' AS coverage, s.report->'findings_truncated' AS findings_truncated
                       FROM plan_tasks t LEFT JOIN users u ON u.id = t.owner_id LEFT JOIN users b ON b.id = t.accepted_by LEFT JOIN LATERAL (
                           SELECT * FROM scan_history h WHERE h.org_id = t.org_id AND h.target_key = t.target_key AND h.report IS NOT NULL
                           ORDER BY h.created_at DESC LIMIT 1) s ON TRUE
                       WHERE t.org_id = %s ORDER BY t.created_at, t.algorithm""", (ctx["org"]["id"],))
        tasks = []
        for row in cur.fetchall():
            found = _real({"findings": row.pop("found") or []})
            whole = complete({"coverage": row.pop("coverage"), "findings_truncated": row.pop("findings_truncated")})
            uses = [f for f in found if f["vulnerability"] == row["algorithm"]]
            tasks.append({**row, "uses_left": len(uses), "uses_complete": whole, "quantum": row["algorithm"] in QUANTUM,
                          "replacement": uses[0].get("replacement", "") if uses else "", "places": [{"file": f["file"], "line": f["line"]} for f in uses[:20]]})
    return {"tasks": tasks}


@app.post("/plan/from-scan/{scan_id}", tags=["Plan"])
@limiter.limit("60/hour")
def plan_from_scan(request: Request, scan_id: str, algorithm: str | None = Query(None, max_length=60), ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    org_id = ctx["org"]["id"]
    seen = scope(ctx["user"])
    with db_cursor() as cur:
        scan = get_scan(cur, seen, scan_id)
        if not scan["report"] or scan["report"]["type"] != "code":
            raise HTTPException(status_code=409, detail="A plan can be made from a saved code scan.")
        if scan["org_id"] != org_id:
            raise HTTPException(status_code=409, detail="This scan was made before you joined the organization. Scan again, then add it to the plan.")
        added = 0
        names = {f["vulnerability"] for f in _real(scan["report"])}
        if algorithm is not None and algorithm not in names:
            raise HTTPException(status_code=404, detail="This scan did not find that.")
        for name in sorted(names if algorithm is None else {algorithm}):
            cur.execute("""INSERT INTO plan_tasks (id, org_id, target_key, target, algorithm) VALUES (%s, %s, %s, %s, %s)
                           ON CONFLICT (org_id, target_key, algorithm) DO NOTHING""", (str(uuid.uuid4()), org_id, scan["target_key"], scan["target"], name))
            added += cur.rowcount
    audit(request, "plan.add", ctx["user"], org_id, f"scan:{scan_id}")
    return {"added": added, "message": f"Added {added} task{'s' if added != 1 else ''} to your plan." if added else "This is already in your plan." if algorithm else "Everything in this scan is already in your plan."}


@app.patch("/plan/{task_id}", tags=["Plan"])
@limiter.limit("300/hour")
def change_task(request: Request, task_id: str, body: TaskChange, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    org, accept = ctx["org"], body.status == "accepted"
    if accept:
        today = datetime.date.today()
        if not can(ctx["role"], Perm.RISK_ACCEPT):
            raise HTTPException(status_code=403, detail="Only the owner or an admin can accept a risk.")
        if len((body.accept_reason or "").strip()) < 10 or not body.accept_until:
            raise HTTPException(status_code=400, detail="To accept a risk, give the reason and the date to look at it again.")
        if not today < body.accept_until <= today + datetime.timedelta(days=366):
            raise HTTPException(status_code=400, detail="Choose a review date within the next 12 months.")
    with db_cursor() as cur:
        owner_id = None
        if body.owner_email:
            cur.execute("""SELECT u.id FROM users u JOIN org_members m ON m.user_id = u.id AND m.org_id = %s WHERE u.email = %s""", (org["id"], body.owner_email.lower().strip()))
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=400, detail="Choose someone in your organization.")
            owner_id = row["id"]
        cur.execute("""UPDATE plan_tasks SET status = COALESCE(%s, status), note = COALESCE(%s, note), updated_at = NOW(),
                              owner_id = CASE WHEN %s THEN %s ELSE owner_id END, due_on = CASE WHEN %s THEN NULL ELSE COALESCE(%s, due_on) END
                       WHERE id = %s AND org_id = %s""",
                    (body.status, body.note, body.owner_email is not None, owner_id, body.clear_due, body.due_on, task_id, org["id"]))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Task not found.")
        if body.status:
            cur.execute("""UPDATE plan_tasks SET accept_reason = %s, accept_until = %s, accepted_by = %s, accepted_at = CASE WHEN %s THEN NOW() END, accept_alerted = FALSE
                           WHERE id = %s AND org_id = %s""", (body.accept_reason.strip() if accept else "", body.accept_until if accept else None, ctx["user"]["id"] if accept else None, accept, task_id, org["id"]))
    if body.status:
        audit(request, "plan.status", ctx["user"], org["id"], f"task:{task_id} status:{body.status}")
    return {"message": "Saved."}


@app.delete("/plan/{task_id}", tags=["Plan"])
@limiter.limit("60/hour")
def delete_task(request: Request, task_id: str, ctx: dict = Depends(require(Perm.SCAN_RUN))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("DELETE FROM plan_tasks WHERE id = %s AND org_id = %s", (task_id, ctx["org"]["id"]))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Task not found.")
    return {"message": "Task removed."}
