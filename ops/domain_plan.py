"""Prints every setting for moving to a new domain. It changes nothing and needs no password.

    python ops/domain_plan.py example.com                 step 1: the new address works beside the old one
    python ops/domain_plan.py example.com --step switch   step 2: the new address is the main one, the old one still works
    python ops/domain_plan.py example.com --step retire   step 3: the old address sends people to the new one

The company site is at example.com and the product at quantumguard.example.com. Other names: --site and --api.
Read docs/DOMAIN-MOVE.md first."""

import argparse
import re

OLD = {"site": "quantumguard.site", "api": "api.quantumguard.site"}
# Names under which people register domains, such as example.co.uk. Enough to warn, not a full list
SHARED = re.compile(r"\.(co|com|org|net|gov|ac|edu|firm|gen|ind)\.[a-z]{2}$")


def registered(host: str) -> str:
    """The part someone buys. Browsers send our session cookie only between names under the same one."""
    return ".".join(host.split(".")[-3 if SHARED.search(host) else -2:])


def plan(domain: str, step: str = "both", site: str = "", api: str = "", old: dict = OLD) -> dict:
    domain = domain.lower().strip().removeprefix("https://").strip("/")
    site, api = site or f"quantumguard.{domain}", api or f"api.{domain}"
    for host in (domain, site, api):
        if not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}", host):
            raise ValueError(f"{host} is not a domain name")
    if registered(site) != registered(api):
        raise ValueError("The site and its API must be under the same domain. Otherwise browsers keep the session cookie back and nobody can sign in")
    if step not in ("both", "switch", "retire"):
        raise ValueError("The step is both, switch or retire")
    new_site, new_api, old_site, old_api = (f"https://{h}" for h in (site, api, old["site"], old["api"]))
    main_new = step != "both"
    ordered = lambda a, b: ",".join([a, b] if main_new else [b, a])  # noqa: E731
    www = f"https://www.{old['site']}"
    render = {"FRONTEND_URL": new_site if main_new else old_site, "CORS_ORIGINS": ordered(new_site, f"{old_site},{www}"), "PUBLIC_API_URLS": ordered(new_api, old_api), "LIVE_SITES": f"{new_site},{old_site},{www}"}
    vercel = {"VITE_SITES": f"{new_site}={new_api}" if step == "retire" else ordered(f"{new_site}={new_api}", f"{old_site}={old_api}"), "VITE_BRAND_SITE": f"https://{domain}"}
    if main_new:
        render |= {"MAIL_DOMAIN": domain, "MAIL_FROM": f"QuantumGuard <support@{domain}>", "SUPPORT_EMAIL": f"support@{domain}", "SALES_EMAIL": f"sales@{domain}"}
        vercel |= {"VITE_MAIL_DOMAIN": domain, "VITE_CAREERS_ADDRESS": f"careers@{domain}"}
    if step == "retire":
        vercel |= {"RETIRED_SITES": f"{old['site']},www.{old['site']}"}
    return {"step": step, "domain": domain, "site": new_site, "api": new_api, "old_api": old_api, "render": render, "vercel": vercel, "mailboxes": [f"{n}@{domain}" for n in ("support", "security", "privacy", "legal", "sales", "careers")],
            "callbacks": [f"{new_api}/auth/sso/callback", f"{old_api}/auth/sso/callback"], "hosts": {site: "Vercel", api: "Render", domain: "Cloudflare Pages (the MANGSRI site)"}}


def show(p: dict) -> str:
    out = [f"Step: {p['step']}", "", "Render, environment (keep everything else as it is):", *(f"  {k}={v}" for k, v in p["render"].items()),
           "", "Vercel, environment for Production, then deploy again:", *(f"  {k}={v}" for k, v in p["vercel"].items())]
    if p["step"] == "both":
        out += ["", "Add these names where they are hosted. Each host shows the DNS record to create:", *(f"  {h}  at {where}" for h, where in p["hosts"].items()),
                "", "Zoho Mail: add the domain and create the DNS records Zoho shows (MX, SPF, DKIM). Then these addresses, as mailboxes or aliases:", *(f"  {m}" for m in p["mailboxes"]),
                "", "Firebase console, Authentication, Settings, Authorized domains. Add:", f"  {p['site'].removeprefix('https://')}",
                "", "Customers with company sign-in add this redirect address at their provider, before step 2:", f"  {p['callbacks'][0]}"]
    if p["step"] == "switch":
        out += ["", "GitHub, repository variable for the scheduled checks:", f"  API_URL={p['api']}", "", "Stripe, once payments are approved. Webhook address:", f"  {p['api']}/stripe-webhook",
                "", "Academy, when it is published:", f"  PUBLIC_URL=https://academy.{p['domain']}", f"  PRODUCT_SITE={p['site']}", f"  MAIL_DOMAIN={p['domain']}"]
    if p["step"] == "retire":
        out += ["", "Keep the old domain and its API for at least a year: badges, build scripts and links in old messages use them.", "When nothing went wrong for a month, set RETIRED_FOR_GOOD=true so that search engines move their entries."]
    return "\n".join([*out, "", "Check afterwards:", f"  python ops/check_deployment.py {p['site']} {p['api']} production"])


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("domain"), a.add_argument("--step", default="both", choices=("both", "switch", "retire")), a.add_argument("--site", default=""), a.add_argument("--api", default="")
    given = a.parse_args()
    try:
        print(show(plan(given.domain, given.step, given.site, given.api)))
    except ValueError as exc:
        raise SystemExit(str(exc))
