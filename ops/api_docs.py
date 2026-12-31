"""Writes docs/API.md from the code, so the list cannot fall behind. Run: python ops/api_docs.py"""

import inspect
import os
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
SAY = {
    "GET /collectors": "Collectors, scheduled scans and past runs", "POST /collectors": "Add a collector and get its one-time code", "DELETE /collectors/{collector_id}": "Delete a revoked collector and everything it found", "/collectors/{collector_id}/revoke": "Take away a collector's access",
    "/collectors/stop": "Emergency stop for every collector", "/collectors/resume": "End the emergency stop", "/collectors/{collector_id}/scans": "Start or schedule an authorized scan", "/collectors/scans/{scan_id}": "Cancel a scan or its schedule",
    "/collector/ca": "Public certificate for the mTLS gateway", "/collector/enroll": "For collectors: trade the one-time code for a certificate", "/collector/renew": "For collectors: a new certificate", "/collector/poll": "For collectors: ask for work and report progress", "/collector/results": "For collectors: send what was found",
    "/estate": "Overview of everything collectors found", "/estate/items": "The inventory, with filters", "/estate/certificates": "Certificates, soonest end first", "PATCH /estate/work/{rule}": "Plan the repair of a kind of finding, or accept the risk", "DELETE /estate/work/{rule}": "Take it out of the plan", "/estate/work/{rule}/ticket/{kind}": "Make a ticket in Jira, ServiceNow or GitHub",
    "/estate/evidence": "Findings and scans by standard", "/estate/cbom": "CBOM of the estate", "/integrations": "Connected tools", "POST /integrations/{kind}": "Connect a tool", "DELETE /integrations/{kind}": "Remove a tool and its token", "/integrations/{kind}/test": "Send a test message",
    "GET /org/sso": "Company sign-in settings, for the owner", "PATCH /org/sso": "Turn company sign-in on, or require it", "DELETE /org/sso": "Remove company sign-in", "POST /org/sso/domains": "Add an e-mail domain",
    "/org/sso/domains/{domain_id}/verify": "Look for the DNS record", "DELETE /org/sso/domains/{domain_id}": "Remove an e-mail domain", "/auth/sso/start": "Start a company sign-in", "/auth/sso/callback": "Where the company's server sends the browser back",
    "GET /support": "Own support requests, and shared ones for the owner and admins", "POST /support": "Send a support request", "/support/{ticket_id}": "A request with its answers", "/support/{ticket_id}/close": "Close a request",
    "GET /admin/support": "Support requests, for the people who run QuantumGuard", "GET /admin/support/{ticket_id}": "Read a support request", "/admin/support/{ticket_id}/messages": "Answer a support request", "PATCH /admin/support/{ticket_id}": "Change the status of a support request",
    "/risk-report": "The risk report of the organization", "/risk-report/mail": "Get the risk report by e-mail every week or month, or never", "/org/subscription": "Plan, limits and what is used", "/org/subscription/checkout": "Start paying for the organization. Off during the beta",
    "/auth/register": "Create an account", "/auth/login": "Sign in with a password", "/auth/me": "Who is signed in", "/auth/logout": "End this session", "/auth/logout-all": "End every session", "/auth/sessions": "Signed-in devices", "/auth/sessions/{session_id}": "Sign one device out",
    "/auth/reauth": "Confirm who you are before a sensitive step", "/auth/google/link": "Link Google to an account that has a password", "/auth/google/unlink": "Remove the Google link",
    "/auth/change-password": "Change the password and end other sessions", "/auth/history": "Own scan scores", "/org/create": "Create an organization",
    "/org/invitations/{invitation_id}/{decision}": "Answer an invitation: `accept` or `decline`", "/org/me": "Organization and members", "/org/scans": "Scans of the organization",
    "PATCH /org/member/{email}": "Change a role", "GET /org/api-keys": "List API keys", "POST /org/api-keys": "Create an API key, shown once", "/org/api-keys/{key_id}": "Revoke an API key",
    "/org/audit-log": "Security events", "/": "Name and version", "/health": "Is the service and its database up?", "/public-scan-zip": "Scan an uploaded ZIP file", "/scan-github": "Scan a GitHub repository",
    "/check-agility": "How easily can the cryptography be changed?", "/analyze-tls": "Check a domain", "/unified-risk": "Code, domain and agility together", "/badge/{owner}/{repo}": "Score badge as SVG",
    "/export-cbom": "CBOM of a repository", "/export-cbom-zip": "CBOM of a ZIP file", "/create-checkout-session": "Start a payment. Off during the beta", "/stripe-webhook": "Messages from Stripe, signature checked",
    "/customer-portal": "Stripe customer pages", "/rate": "Rate a scan", "/ratings/summary": "Average rating", "/auth/verify-email": "Confirm an address", "/auth/resend-verification": "Send the confirmation again",
    "/auth/forgot-password": "Ask for a reset link", "/auth/reset-password": "Set a new password with the link", "/auth/mfa/login": "Second step of signing in", "/auth/mfa/setup": "Start two-step sign-in",
    "/auth/mfa/enable": "Turn it on with a first code", "/auth/mfa/disable": "Turn it off", "/auth/profile": "Change name or e-mail alerts", "/auth/export": "Download own data", "GET /assets": "List assets", "POST /assets": "Add a domain or repository",
    "/assets/{asset_id}/verify": "Check the proof of control", "PATCH /assets/{asset_id}": "Change name, importance or schedule", "DELETE /assets/{asset_id}": "Remove an asset", "/notifications": "Alerts", "/notifications/read": "Mark alerts as read",
    "/contact": "Send a contact or demo request", "/admin/summary": "Totals", "/admin/leads": "Contact requests", "/admin/leads/{lead_id}": "Mark a request", "/org": "Rename the organization", "/org/pending": "Invitations not answered yet",
    "/org/pending/{invitation_id}": "Withdraw an invitation", "/demo/session": "Open the read-only demo", "/scans": "Saved scans", "GET /scans/{scan_id}": "One saved report", "DELETE /scans/{scan_id}": "Delete a saved scan",
    "/scans/{scan_id}/compare/{older_id}": "New, fixed and unchanged findings", "/scans/{scan_id}/cbom": "CBOM of a saved scan", "/overview": "Numbers for the overview page", "/plan": "Migration tasks",
    "/plan/from-scan/{scan_id}": "Add tasks for the findings of a scan", "PATCH /plan/{task_id}": "Change a task", "DELETE /plan/{task_id}": "Delete a task",
}


def every_route(routes):
    from fastapi.routing import APIRoute
    for r in routes:
        if isinstance(r, APIRoute):
            yield r
        else:
            inner = getattr(r, "original_router", r)
            yield from every_route(getattr(inner, "routes", []))


def access(dependant) -> str:
    names, perms = set(), []
    stack = [dependant]
    while stack:
        for d in stack.pop().dependencies:
            stack.append(d)
            names.add(getattr(d.call, "__qualname__", ""))
            for cell in getattr(d.call, "__closure__", None) or ():
                if type(cell.cell_contents).__name__ == "Perm":
                    perms.append(cell.cell_contents.value)
    if "platform_admin" in names:
        return "Service administrator"
    if perms:
        return "Organization permission `" + "`, `".join(sorted(set(perms))) + "`"
    if "get_current_user" in names:
        return "Signed in"
    return "Anyone. Token or `X-API-Key` raises the limit" if "get_optional_identity" in names else "Anyone"


def build() -> str:
    os.environ.setdefault("JWT_SECRET_KEY", "x" * 40)
    os.environ.setdefault("ENVIRONMENT", "development")
    sys.path.insert(0, str(ROOT))
    import api
    out = ["# API", "", "The base address is shown in the documentation on the site. Written by `ops/api_docs.py` from the code; do not edit by hand.", "",
           "Send a token as `Authorization: Bearer <token>`, or an organization key as `X-API-Key`. Keys work only for scanning. Errors look like `{\"detail\": \"what went wrong\"}`. Status 429 means that a limit was reached.", "",
           "| Method | Address | What it does | Who | Fields |", "|---|---|---|---|---|"]
    special = {"/internal/monitor": "Timer with `X-Monitor-Key`", "/stripe-webhook": "Stripe", "/scan": "Only on your own server, with `LOCAL_SCAN_ROOT`"}
    for r in sorted(every_route(api.app.routes), key=lambda r: (r.path, sorted(r.methods))):
        method = sorted(r.methods - {"HEAD"})[0]
        doc = (inspect.getdoc(r.endpoint) or "").split("\n\n")[0].replace("\n", " ")
        what = SAY.get(f"{method} {r.path}") or SAY.get(r.path) or doc
        assert what, f"Describe {method} {r.path} in ops/api_docs.py"
        fields = []
        for p in r.dependant.body_params + r.dependant.query_params:
            model = getattr(p.field_info, "annotation", None)
            inner = getattr(model, "model_fields", None)
            fields += [f"`{n}`{'' if f.is_required() else '?'}" for n, f in inner.items()] if inner else [f"`{p.name}`"]
        out.append(f"| {method} | `{r.path}` | {what} | {special.get(r.path) or access(r.dependant)} | {' '.join(fields)} |")
    return "\n".join(out) + "\n\nA question mark after a field means that it is optional.\n"


if __name__ == "__main__":
    (ROOT / "docs/API.md").write_text(build(), encoding="utf-8")
