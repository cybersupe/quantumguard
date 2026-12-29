"""Support requests from signed-in people, and the answers from the people who run QuantumGuard."""

import os
import uuid

from fastapi import BackgroundTasks, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

import api
from api import app, audit, db_cursor, get_current_user, limiter, system_cursor
from core import mailer
from services.accounts import need_db, not_demo
from services.business import platform_admin

MAX_OPEN = 20


class NewTicket(BaseModel):
    subject: str = Field(min_length=3, max_length=150)
    category: str = Field("question", pattern="^(question|problem|billing|security)$")
    body: str = Field(min_length=1, max_length=5000)
    share: bool = False                 # let the organization's owner and admins read it

class Reply(BaseModel):
    body: str = Field(min_length=1, max_length=5000)

class StaffChange(BaseModel):
    status: str = Field(pattern="^(open|answered|closed)$")


def staffed() -> bool:
    """Somebody can read and answer. Without that we must not take requests."""
    return bool(os.getenv("PLATFORM_ADMIN_EMAILS", "").strip())


def _visible(user: dict) -> tuple[str, dict]:
    """Your own requests, and shared ones if you run the organization."""
    org = api.db_get_membership(user["id"])
    return "(t.user_id = %(user)s OR (t.shared AND t.org_id = %(org)s))", {"user": user["id"], "org": org["id"] if org and org["role"] in ("owner", "admin") else None}


def _clean(text: str) -> str:
    text = text.strip()
    if not text:
        raise HTTPException(status_code=400, detail="Write a message first.")
    return text


def _thread(cur, ticket_id: str) -> list:
    cur.execute("""SELECT m.id, m.body, m.from_staff, m.created_at, CASE WHEN m.from_staff THEN 'QuantumGuard support' ELSE COALESCE(NULLIF(u.name, ''), u.email, 'Former member') END AS author
                   FROM support_messages m LEFT JOIN users u ON u.id = m.author_id WHERE m.ticket_id = %s ORDER BY m.created_at, m.id""", (ticket_id,))
    return [dict(r) for r in cur.fetchall()]


def _tell_staff(tasks: BackgroundTasks, title: str, ticket_id: str) -> None:
    inbox = os.getenv("SUPPORT_EMAIL", "").strip()
    if inbox:
        tasks.add_task(mailer.send, inbox, title, ["Open administration to read it and answer."], ("Open the request", f"{mailer.SITE}/app/admin?ticket={ticket_id}"))


@app.get("/support", tags=["Support"])
def my_tickets(user: dict = Depends(get_current_user)):
    need_db()
    where, args = _visible(user)
    with db_cursor() as cur:
        cur.execute(f"""SELECT t.id, t.subject, t.category, t.status, t.shared, t.created_at, t.updated_at, t.user_id = %(user)s AS mine
                        FROM support_tickets t WHERE {where} ORDER BY t.status = 'closed', t.updated_at DESC LIMIT 200""", args)
        return {"tickets": [dict(r) for r in cur.fetchall()], "open_for_requests": staffed(), "email": mailer.configured()}


@app.post("/support", tags=["Support"], status_code=201)
@limiter.limit("10/hour")
def open_ticket(request: Request, body: NewTicket, tasks: BackgroundTasks, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user)
    if not staffed():
        raise HTTPException(status_code=503, detail="We cannot take requests here yet. Write to support@quantumguard.site.")
    org, ticket_id, text = api.db_get_membership(user["id"]), str(uuid.uuid4()), _clean(body.body)
    with db_cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM support_tickets WHERE user_id = %s AND status <> 'closed'", (user["id"],))
        if cur.fetchone()["n"] >= MAX_OPEN:
            raise HTTPException(status_code=409, detail=f"You have {MAX_OPEN} open requests. Close one first.")
        cur.execute("INSERT INTO support_tickets (id, org_id, user_id, subject, category, shared) VALUES (%s, %s, %s, %s, %s, %s)",
                    (ticket_id, org["id"] if org else None, user["id"], " ".join(body.subject.split()), body.category, bool(org and body.share)))
        cur.execute("INSERT INTO support_messages (id, ticket_id, author_id, body) VALUES (%s, %s, %s, %s)", (str(uuid.uuid4()), ticket_id, user["id"], text))
    audit(request, "support.open", user, org["id"] if org and body.share else None, f"ticket:{ticket_id}")
    _tell_staff(tasks, f"New support request ({body.category})", ticket_id)
    return {"id": ticket_id, "message": "Your request is saved. The answer appears here."}


@app.get("/support/{ticket_id}", tags=["Support"])
def read_ticket(ticket_id: str, user: dict = Depends(get_current_user)):
    need_db()
    where, args = _visible(user)
    with db_cursor() as cur:
        cur.execute(f"SELECT t.*, t.user_id = %(user)s AS mine FROM support_tickets t WHERE t.id = %(id)s AND {where}", {**args, "id": ticket_id})
        ticket = cur.fetchone()
        if not ticket:
            raise HTTPException(status_code=404, detail="Request not found.")
        return {**{k: ticket[k] for k in ("id", "subject", "category", "status", "shared", "created_at", "mine")}, "messages": _thread(cur, ticket_id)}


@app.post("/support/{ticket_id}/messages", tags=["Support"], status_code=201)
@limiter.limit("60/hour")
def add_message(request: Request, ticket_id: str, body: Reply, tasks: BackgroundTasks, user: dict = Depends(get_current_user)):
    """Writing again opens a closed request."""
    need_db(), not_demo(user)
    text, (where, args) = _clean(body.body), _visible(user)
    with db_cursor() as cur:
        cur.execute(f"UPDATE support_tickets t SET status = 'open', updated_at = NOW() WHERE t.id = %(id)s AND {where}", {**args, "id": ticket_id})
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Request not found.")
        cur.execute("INSERT INTO support_messages (id, ticket_id, author_id, body) VALUES (%s, %s, %s, %s)", (str(uuid.uuid4()), ticket_id, user["id"], text))
    _tell_staff(tasks, "New message on a support request", ticket_id)
    return {"message": "Sent."}


@app.post("/support/{ticket_id}/close", tags=["Support"])
@limiter.limit("60/hour")
def close_ticket(request: Request, ticket_id: str, user: dict = Depends(get_current_user)):
    need_db(), not_demo(user)
    where, args = _visible(user)
    with db_cursor() as cur:
        cur.execute(f"UPDATE support_tickets t SET status = 'closed', updated_at = NOW() WHERE t.id = %(id)s AND {where}", {**args, "id": ticket_id})
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Request not found.")
    return {"message": "Closed. Write again to open it."}


# ── For the people who run QuantumGuard ──────────────────────

@app.get("/admin/support", tags=["Admin"])
def staff_tickets(status: str = Query("", pattern="^(|open|answered|closed)$"), admin: dict = Depends(platform_admin)):
    with system_cursor() as cur:
        cur.execute("""SELECT t.id, t.subject, t.category, t.status, t.created_at, t.updated_at, u.email, o.name AS org_name
                       FROM support_tickets t JOIN users u ON u.id = t.user_id LEFT JOIN organizations o ON o.id = t.org_id
                       WHERE %s = '' OR t.status = %s ORDER BY t.status = 'open' DESC, t.category = 'security' DESC, t.updated_at LIMIT 200""", (status, status))
        return {"tickets": [dict(r) for r in cur.fetchall()]}


@app.get("/admin/support/{ticket_id}", tags=["Admin"])
def staff_read(request: Request, ticket_id: str, admin: dict = Depends(platform_admin)):
    with system_cursor() as cur:
        cur.execute("""SELECT t.id, t.subject, t.category, t.status, t.created_at, u.email, o.name AS org_name FROM support_tickets t
                       JOIN users u ON u.id = t.user_id LEFT JOIN organizations o ON o.id = t.org_id WHERE t.id = %s""", (ticket_id,))
        ticket = cur.fetchone()
        if not ticket:
            raise HTTPException(status_code=404, detail="Request not found.")
        thread = _thread(cur, ticket_id)
    audit(request, "admin.support_read", admin, target=f"ticket:{ticket_id}")
    return {**ticket, "messages": thread}


@app.post("/admin/support/{ticket_id}/messages", tags=["Admin"], status_code=201)
def staff_reply(request: Request, ticket_id: str, body: Reply, tasks: BackgroundTasks, admin: dict = Depends(platform_admin)):
    text = _clean(body.body)
    with system_cursor() as cur:
        cur.execute("UPDATE support_tickets t SET status = 'answered', updated_at = NOW() FROM users u WHERE t.id = %s AND u.id = t.user_id RETURNING u.email, t.subject", (ticket_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Request not found.")
        cur.execute("INSERT INTO support_messages (id, ticket_id, author_id, from_staff, body) VALUES (%s, %s, %s, TRUE, %s)", (str(uuid.uuid4()), ticket_id, admin["id"], text))
    audit(request, "admin.support_reply", admin, target=f"ticket:{ticket_id}")
    # The answer itself stays in the app: it may say something private
    tasks.add_task(mailer.send, row["email"], f"Answer to your request: {row['subject']}", ["We answered your support request. Sign in to read it."], ("Read the answer", f"{mailer.SITE}/app/support/{ticket_id}"))
    return {"message": "Sent." if mailer.configured() else "Saved. E-mail is not set up, so the person sees it only in the app."}


@app.patch("/admin/support/{ticket_id}", tags=["Admin"])
def staff_change(request: Request, ticket_id: str, body: StaffChange, admin: dict = Depends(platform_admin)):
    with system_cursor() as cur:
        cur.execute("UPDATE support_tickets SET status = %s, updated_at = NOW() WHERE id = %s", (body.status, ticket_id))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Request not found.")
    audit(request, "admin.support_status", admin, target=f"ticket:{ticket_id} status:{body.status}")
    return {"message": "Saved."}
