"""Contact requests, platform administration, organization settings and the read-only demo."""

import os
import secrets
import uuid

from fastapi import BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, Field

import api
from api import app, audit, db_cursor, get_current_user, limiter, require, system_cursor
from core import brand, mailer, sessions
from core.rbac import Perm
from services import accounts
from services.accounts import need_db, not_demo
from services.store import code_report, dumps, target_key

DEMO_EMAIL = "demo@quantumguard.invalid"


class ContactBody(BaseModel):
    topic: str = Field(pattern="^(demo|sales|support|academy)$")
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(max_length=254, pattern=api._EMAIL)
    company: str = Field("", max_length=150)
    message: str = Field("", max_length=3000)
    website: str = Field("", max_length=200)      # hidden field: only bots fill it in

class LeadChange(BaseModel):
    status: str = Field(pattern="^(new|contacted|closed)$")

class OrgName(BaseModel):
    name: str = Field(min_length=2, max_length=100)

class NewOwner(BaseModel):
    email: str = Field(max_length=254)


@app.post("/contact", tags=["Contact"])
@limiter.limit("5/hour")
def contact(request: Request, body: ContactBody, tasks: BackgroundTasks):
    need_db()
    inbox, admins = os.getenv("SALES_EMAIL", "").strip(), os.getenv("PLATFORM_ADMIN_EMAILS", "").strip()
    if not admins and not (inbox and mailer.configured()):
        # Nobody could ever read it, so do not say that we will reply
        raise HTTPException(status_code=503, detail=f"We cannot take messages here yet. Write to {brand.SUPPORT}.")
    if not body.website:
        with system_cursor() as cur:
            cur.execute("INSERT INTO leads (id, topic, name, email, company, message) VALUES (%s, %s, %s, %s, %s, %s)",
                        (str(uuid.uuid4()), body.topic, body.name.strip(), body.email.lower().strip(), body.company.strip(), body.message.strip()))
        if inbox:
            tasks.add_task(mailer.send, inbox, f"New {body.topic} request from {body.name}",
                           [f"Name: {body.name}", f"E-mail: {body.email}", f"Company: {body.company or 'not given'}", body.message or "No message."],
                           ("Open requests", f"{mailer.SITE}/app/admin"))
    return {"message": "Thank you. We have your message and will reply by e-mail."}


# ── Platform administration ──────────────────────────────────

def platform_admin(user: dict = Depends(get_current_user)) -> dict:
    """Named in PLATFORM_ADMIN_EMAILS, with a confirmed address and two-step sign-in."""
    allowed = {e.strip().lower() for e in os.getenv("PLATFORM_ADMIN_EMAILS", "").split(",") if e.strip()}
    if user["email"] not in allowed:
        raise HTTPException(status_code=404, detail="Not Found")
    if not user.get("email_verified_at") or not user.get("totp_enabled_at"):
        raise HTTPException(status_code=403, detail="Turn on two-step sign-in and confirm your e-mail address to open administration.")
    return user


@app.get("/admin/summary", tags=["Admin"])
def admin_summary(admin: dict = Depends(platform_admin)):
    with system_cursor() as cur:
        cur.execute("""SELECT (SELECT COUNT(*) FROM users WHERE NOT is_demo) AS users, (SELECT COUNT(*) FROM users WHERE created_at > NOW() - INTERVAL '30 days' AND NOT is_demo) AS new_users,
                              (SELECT COUNT(*) FROM organizations) AS organizations, (SELECT COUNT(*) FROM scan_history WHERE created_at > NOW() - INTERVAL '30 days') AS scans_30_days,
                              (SELECT COUNT(*) FROM assets WHERE schedule <> 'off') AS monitored, (SELECT pg_size_pretty(pg_database_size(current_database()))) AS database_size""")
        return {**cur.fetchone(), "email": mailer.transport() or "not set up", "google_sign_in": api._firebase_auth, "billing": api.BILLING_ENABLED}


@app.get("/admin/leads", tags=["Admin"])
def admin_leads(admin: dict = Depends(platform_admin)):
    with system_cursor() as cur:
        cur.execute("SELECT * FROM leads ORDER BY status = 'new' DESC, created_at DESC LIMIT 200")
        return {"leads": [dict(r) for r in cur.fetchall()]}


@app.patch("/admin/leads/{lead_id}", tags=["Admin"])
def admin_change_lead(request: Request, lead_id: str, body: LeadChange, admin: dict = Depends(platform_admin)):
    with system_cursor() as cur:
        cur.execute("UPDATE leads SET status = %s WHERE id = %s", (body.status, lead_id))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Request not found.")
    audit(request, "admin.lead", admin, target=f"lead:{lead_id} status:{body.status}")
    return {"message": "Saved."}


# ── Organization settings ────────────────────────────────────

@app.patch("/org", tags=["Org"])
@limiter.limit("20/hour")
def rename_org(request: Request, body: OrgName, ctx: dict = Depends(require(Perm.ADMIN_MANAGE))):
    not_demo(ctx["user"])
    with db_cursor() as cur:
        cur.execute("UPDATE organizations SET name = %s WHERE id = %s", (body.name.strip(), ctx["org"]["id"]))
    audit(request, "org.rename", ctx["user"], ctx["org"]["id"])
    return {"message": "Saved."}


@app.post("/org/transfer", tags=["Org"])
@limiter.limit("5/hour")
def transfer_org(request: Request, body: NewOwner, ctx: dict = Depends(require(Perm.ADMIN_MANAGE))):
    """Hand the organization to another member. The previous owner stays as an admin."""
    org, user = ctx["org"], ctx["user"]
    not_demo(user), sessions.need_fresh(user)
    with db_cursor() as cur:
        cur.execute("SELECT owner_id FROM organizations WHERE id = %s FOR UPDATE", (org["id"],))
        member = api._find_member(cur, org["id"], body.email)
        if member["user_id"] == user["id"]:
            raise HTTPException(status_code=400, detail="You already own this organization.")
        cur.execute("UPDATE organizations SET owner_id = %s WHERE id = %s", (member["user_id"], org["id"]))
        cur.execute("UPDATE org_members SET role = CASE WHEN user_id = %s THEN 'owner' ELSE 'admin' END WHERE org_id = %s AND user_id IN (%s, %s)",
                    (member["user_id"], org["id"], member["user_id"], user["id"]))
    for person in (user, {"email": member["user_email"]}):
        accounts._tell(person, f"{org['name']} has a new owner", f"{member['user_email']} now owns the organization. If you did not expect this, write to {brand.SUPPORT}.", request)
    audit(request, "org.transfer", user, org["id"], f"user:{member['user_id']}")
    return {"message": f"{member['user_email']} now owns {org['name']}."}


@app.get("/org/pending", tags=["Org"])
def pending_invitations(ctx: dict = Depends(require(Perm.MEMBER_INVITE))):
    with db_cursor() as cur:
        cur.execute("SELECT id, email, role, expires_at FROM org_invitations WHERE org_id = %s AND status = 'pending' AND expires_at > NOW() ORDER BY created_at DESC", (ctx["org"]["id"],))
        return {"invitations": [dict(r) for r in cur.fetchall()]}


@app.delete("/org/pending/{invitation_id}", tags=["Org"])
@limiter.limit("60/hour")
def cancel_invitation(request: Request, invitation_id: str, ctx: dict = Depends(require(Perm.MEMBER_INVITE))):
    with db_cursor() as cur:
        cur.execute("UPDATE org_invitations SET status = 'cancelled' WHERE id = %s AND org_id = %s AND status = 'pending'", (invitation_id, ctx["org"]["id"]))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Invitation not found.")
    audit(request, "org.invitation_cancel", ctx["user"], ctx["org"]["id"], f"invitation:{invitation_id}")
    return {"message": "Invitation cancelled."}


# ── Demo ─────────────────────────────────────────────────────
# A shared read-only account. Its scans are real scanner output for sample applications we wrote.

def seed_demo() -> str:
    from core.archive import safe_extract  # noqa: F401  (same process, same scanner as real scans)
    with system_cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(727275)")
        cur.execute("SELECT id FROM users WHERE email = %s", (DEMO_EMAIL,))
        row = cur.fetchone()
        if row:
            return row["id"]
        owner, viewer, org = (str(uuid.uuid4()) for _ in range(3))
        for user_id, email, name in ((owner, "demo-owner@quantumguard.invalid", "Sample owner"), (viewer, DEMO_EMAIL, "Demo visitor")):
            cur.execute("INSERT INTO users (id, email, name, hashed_password, is_demo, email_verified_at, email_alerts) VALUES (%s, %s, %s, %s, TRUE, NOW(), FALSE)",
                        (user_id, email, name, api.hash_password(secrets.token_urlsafe(32))))
        cur.execute("INSERT INTO organizations (id, name, slug, owner_id) VALUES (%s, 'Sample company (demo)', 'demo', %s)", (org, owner))
        for user_id, email, role in ((owner, "demo-owner@quantumguard.invalid", "owner"), (viewer, DEMO_EMAIL, "auditor")):
            cur.execute("INSERT INTO org_members (id, org_id, user_id, user_email, role) VALUES (%s, %s, %s, %s, %s)", (str(uuid.uuid4()), org, user_id, email, role))
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples")
        # sample-app was scanned "before" and "after" one fix, so the demo can show a comparison
        for folder, name, days in (("sample-app", "sample/web-shop", 14), ("sample-app-fixed", "sample/web-shop", 1), ("sample-service", "sample/payments-service", 1)):
            result, accepted = api.scan_folder(os.path.join(root, folder))
            key = target_key("github", name)
            cur.execute("""INSERT INTO scan_history (id, user_id, user_email, target, score, findings, scan_type, org_id, target_key, report, created_at)
                           VALUES (%s, %s, 'demo', %s, %s, %s, 'github', %s, %s, %s, NOW() - make_interval(days => %s))""",
                        (str(uuid.uuid4()), owner, name, result["quantum_readiness_score"], result["total_findings"], org, key, dumps(code_report(result, accepted)), days))
            for algorithm in sorted({f["vulnerability"] for f in result["findings"] if f["confidence"] != "LOW"}):
                cur.execute("""INSERT INTO plan_tasks (id, org_id, target_key, target, algorithm, status) VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING""",
                            (str(uuid.uuid4()), org, key, name, algorithm, {"RSA": "in_progress"}.get(algorithm, "open")))
        return viewer


@app.post("/demo/session", tags=["Demo"])
@limiter.limit("30/hour")
def demo_session(request: Request):
    if api.db_pool is None or os.getenv("DEMO_ENABLED", "true") != "true":
        raise HTTPException(status_code=503, detail="The demo is not available right now.")
    return api._session(request, api.db_get_user_by_id(seed_demo()), "demo")
