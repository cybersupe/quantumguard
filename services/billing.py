"""The organization's plan: what it includes, what is used, and buying or changing it through Stripe.

Stripe decides who pays. We never see a card. After every event we ask Stripe for the subscription's present state, so
events that arrive late, twice or in the wrong order cannot leave a wrong plan behind."""

import datetime
import logging
import os
import time

from fastapi import Depends, HTTPException, Request

import api
from api import app, audit, db_cursor, limiter, require, system_cursor
from core import brand, sessions
from core.ratelimit import DAILY_SCANS
from core.rbac import Perm, can
from services.accounts import not_demo

logger = logging.getLogger("quantumguard")
PAYING = {"active", "trialing", "past_due"}
PLANS = {
    "free": {"name": "Free beta", "scans_a_day": DAILY_SCANS["free"], "assets": int(os.getenv("MAX_ASSETS_PER_ORG", "25"))},
    "pro": {"name": "Team", "scans_a_day": DAILY_SCANS["pro"], "assets": int(os.getenv("MAX_ASSETS_PAID", "250"))},
}
_price = {"value": None, "until": 0.0}


def plan_of(org: dict) -> dict:
    return PLANS.get(org.get("plan") or "free", PLANS["free"])


def price_id() -> str:
    return os.getenv("STRIPE_TEAM_PRICE_ID", "")


def on_sale() -> bool:
    return bool(api.BILLING_ENABLED and api.stripe is not None and api.stripe.api_key and price_id())


def _need_sale() -> None:
    if not on_sale():
        raise HTTPException(status_code=403, detail="QuantumGuard is free during the beta. There is nothing to buy.")


def price() -> dict | None:
    """From Stripe, so the page can never show another price than the one that is charged."""
    if not on_sale():
        return None
    if _price["until"] < time.monotonic():
        try:
            p = api.stripe.Price.retrieve(price_id())
            _price.update(value={"amount": p["unit_amount"], "currency": p["currency"], "interval": p["recurring"]["interval"]}, until=time.monotonic() + 600)
        except Exception as exc:
            logger.warning("price lookup failed: %s", type(exc).__name__)
            return None
    return _price["value"]


@app.get("/org/subscription", tags=["Org"])
def read_subscription(ctx: dict = Depends(require(Perm.ORG_READ))):
    org = ctx["org"]
    with db_cursor() as cur:
        cur.execute("""SELECT (SELECT COUNT(*) FROM org_members WHERE org_id = %(o)s) AS members, (SELECT COUNT(*) FROM assets WHERE org_id = %(o)s) AS assets,
                              (SELECT COUNT(*) FROM scan_history WHERE org_id = %(o)s AND created_at > NOW() - INTERVAL '30 days') AS scans_30_days,
                              (SELECT COUNT(*) FROM api_keys WHERE org_id = %(o)s AND revoked_at IS NULL AND expires_at > NOW()) AS api_keys""", {"o": org["id"]})
        used = dict(cur.fetchone())
    manager = can(ctx["role"], Perm.BILLING_MANAGE) and not ctx["user"].get("is_demo")
    return {"plan": org["plan"] or "free", **plan_of(org), "used": used, "status": org["subscription_status"], "period_end": org["period_end"],
            "ends": org["cancel_at_period_end"], "on_sale": on_sale(), "team": PLANS["pro"], "price": price(),
            "can_manage": manager, "has_customer": bool(manager and org["stripe_customer_id"])}


@app.post("/org/subscription/checkout", tags=["Org"])
@limiter.limit("10/hour")
def start_checkout(request: Request, ctx: dict = Depends(require(Perm.BILLING_MANAGE))):
    org, user = ctx["org"], ctx["user"]
    not_demo(user), _need_sale(), sessions.need_fresh(user)
    if org["subscription_status"] in PAYING:
        raise HTTPException(status_code=409, detail="This organization already has a plan. Use \"Manage payment\" to change it.")
    marks = {"org_id": org["id"]}
    who = {"customer": org["stripe_customer_id"]} if org["stripe_customer_id"] else {"customer_email": user["email"]}
    try:
        session = api.stripe.checkout.Session.create(
            mode="subscription", line_items=[{"price": price_id(), "quantity": 1}], metadata=marks, subscription_data={"metadata": marks},
            success_url=f"{brand.site_for(request)}/app/team?tab=plan&paid=1", cancel_url=f"{brand.site_for(request)}/app/team?tab=plan", **who)
    except Exception as exc:
        raise api._server_error("org_checkout", exc)
    audit(request, "billing.checkout_start", user, org["id"])
    return {"url": session.url}


@app.post("/org/subscription/portal", tags=["Org"])
@limiter.limit("20/hour")
def open_portal(request: Request, ctx: dict = Depends(require(Perm.BILLING_MANAGE))):
    """Stripe's own page for cards, invoices and cancelling. Works also when nothing is on sale any more."""
    org, user = ctx["org"], ctx["user"]
    not_demo(user), sessions.need_fresh(user), api._need_stripe()
    if not org["stripe_customer_id"]:
        raise HTTPException(status_code=404, detail="This organization has never had a paid plan.")
    try:
        portal = api.stripe.billing_portal.Session.create(customer=org["stripe_customer_id"], return_url=f"{brand.site_for(request)}/app/team?tab=plan")
    except Exception as exc:
        raise api._server_error("org_portal", exc)
    audit(request, "billing.portal_open", user, org["id"])
    return {"url": portal.url}


def apply_event(request: Request, kind: str, data) -> bool:
    """True if the event was about an organization, so it is dealt with here."""
    org_id = (data.get("metadata") or {}).get("org_id")
    if not org_id:
        return False
    subscription_id = data.get("subscription") if kind == "checkout.session.completed" else data.get("id") if kind.startswith("customer.subscription.") else None
    if not subscription_id:
        return True
    try:
        now = api.stripe.Subscription.retrieve(subscription_id)
    except Exception as exc:
        logger.error("Stripe %s: subscription could not be read: %s", kind, type(exc).__name__)
        raise HTTPException(status_code=503, detail="Try again")          # Stripe repeats events that are not answered with 2xx
    if (now.get("metadata") or {}).get("org_id") != org_id:
        logger.error("Stripe %s: subscription belongs to another organization", kind)
        return True
    items = (now.get("items") or {}).get("data") or [{}]
    end = now.get("current_period_end") or items[0].get("current_period_end")        # Stripe moved this field in 2025
    paying = now["status"] in PAYING
    with system_cursor() as cur:
        cur.execute("SELECT stripe_subscription_id, subscription_status FROM organizations WHERE id = %s FOR UPDATE", (org_id,))
        org = cur.fetchone()
        if not org:
            logger.error("Stripe %s: a subscription for an organization that does not exist", kind)
            return True
        if org["stripe_subscription_id"] not in (None, now["id"]) and org["subscription_status"] in PAYING and not paying:
            return True             # news about an old subscription must not end the present one
        cur.execute("""UPDATE organizations SET plan = %s, stripe_customer_id = %s, stripe_subscription_id = %s, subscription_status = %s, period_end = %s, cancel_at_period_end = %s
                       WHERE id = %s""", ("pro" if paying else "free", now["customer"], now["id"], now["status"],
                                          datetime.datetime.fromtimestamp(end, datetime.timezone.utc) if end else None, bool(now.get("cancel_at_period_end")), org_id))
    audit(request, "billing.plan_change", {"id": "stripe", "kind": "system"}, org_id, f"status:{now['status']}")
    return True
