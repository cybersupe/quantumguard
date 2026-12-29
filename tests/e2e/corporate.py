"""Moving domains, real e-mail and company sign-in, used in a browser. One build serves an old and a new address at once,
each with its own API address. Messages go through a real local mail server, and the company is a real OpenID Connect server.

    sh tests/e2e/corporate.sh [folder for pictures]        starts everything, then runs this file
"""

import json
import os
import re
import sys
import time
import uuid
from pathlib import Path

import psycopg2
from playwright.sync_api import expect, sync_playwright

OLD, NEW, COMPANY = "http://127.0.0.1:3999", "http://localhost:3998", "http://127.0.0.1:9300"
SHOTS, MAIL = sys.argv[1] if len(sys.argv) > 1 else "/tmp/shots", Path(os.environ["MAILBOX"]) / "mail.json"
AXE, PASSWORD, SECOND = os.getenv("AXE", ""), "correct horse battery", "another good password"
passed, problems = 0, []
os.makedirs(SHOTS, exist_ok=True)


def check(name, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        problems.append(f"{name} {detail}")


def sql(text, *args):
    with psycopg2.connect(os.environ["DATABASE_URL"]) as db, db.cursor() as cur:
        cur.execute(text, args)


def message(to, subject):
    for _ in range(100):
        found = [m for m in (json.loads(MAIL.read_text()) if MAIL.exists() else []) if m["to"] == [to] and subject in m["subject"]]
        if found:
            return found[-1]
        time.sleep(0.1)
    raise SystemExit(f"FAILED: no message '{subject}' for {to}")


def link(m):
    return re.search(r"http\S+#token=\S+", m["text"]).group(0)


def look(page, name):
    page.wait_for_load_state("networkidle")
    for width in (375, 820, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(150)
        check(f"{name} fits {width}", page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
        page.screenshot(path=f"{SHOTS}/{name}-{width}.png", full_page=True)
    if AXE:
        page.evaluate(open(AXE).read())
        found = page.evaluate("axe.run({runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa']}).then(r => r.violations.map(v => v.id + ': ' + v.nodes[0].target))")
        check(f"{name} accessibility", not found, json.dumps(found)[:300])


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])
    asked = []

    def window():
        page = browser.new_context(viewport={"width": 1280, "height": 900}).new_page()
        page.set_default_timeout(12000)
        page.on("pageerror", lambda e: problems.append(f"script error at {page.url}: {e}"))
        page.on("console", lambda m: problems.append(f"blocked at {page.url}: {m.text}") if "Content Security Policy" in m.text or "CORS" in m.text else None)
        page.on("request", lambda r: asked.append((page.url, r.url)) if ":8099" in r.url else None)
        return page

    def sign_in(page, site, email, password):
        page.goto(site + "/sign-in")
        page.get_by_label("E-mail").fill(email), page.get_by_label("Password").fill(password)
        page.get_by_role("button", name="Sign in", exact=True).click()

    # An account made at the old address works at the new one
    boss_mail, name = f"boss-{uuid.uuid4().hex[:8]}@example.com", f"corp{uuid.uuid4().hex[:8]}.example"
    boss = window()
    boss.goto(OLD + "/register")
    boss.get_by_label("E-mail").fill(boss_mail), boss.get_by_label("Password").fill(PASSWORD)
    boss.get_by_role("button", name="Create account").click()
    boss.wait_for_url(OLD + "/app**")
    first = link(message(boss_mail, "Confirm your e-mail address"))
    check("the message leads back to the site it was asked for on", first.startswith(OLD + "/verify-email"), first)
    boss.goto(first)
    expect(boss.get_by_text(re.compile("confirmed", re.I)).first).to_be_visible()
    sign_in(boss, NEW, boss_mail, PASSWORD)
    boss.wait_for_url(NEW + "/app**")
    boss.goto(NEW + "/app/team")
    boss.get_by_label("Name").fill("Corp Ltd")
    boss.get_by_role("button", name="Create organization").click()
    expect(boss.get_by_role("heading", name="Corp Ltd")).to_be_visible()
    boss.goto(OLD + "/app/team")
    expect(boss.get_by_role("heading", name="Corp Ltd")).to_be_visible()
    check("the same organization at both addresses", True)
    check("each site asks only its own API", asked and all(("127.0.0.1" in page) == ("127.0.0.1" in api) for page, api in asked if page.startswith("http")), str(asked[-1:]))

    # A new password from the message
    lost = window()
    lost.goto(NEW + "/forgot-password")
    lost.get_by_label(re.compile("e-mail", re.I)).fill(boss_mail)
    lost.get_by_role("button", name=re.compile("send", re.I)).click()
    lost.goto(link(message(boss_mail, "Choose a new password")))
    lost.get_by_label(re.compile("password", re.I)).first.fill(SECOND)
    lost.get_by_role("button", name=re.compile("password|save", re.I)).first.click()
    message(boss_mail, "Your password was changed")
    boss.goto(NEW + "/app/team")
    expect(boss.get_by_role("heading", name=re.compile("Sign in"))).to_be_visible()
    check("the other sessions ended", True)
    sign_in(boss, NEW, boss_mail, PASSWORD)
    expect(boss.get_by_role("alert").or_(boss.get_by_text(re.compile("incorrect|do not match|wrong|invalid", re.I))).first).to_be_visible()
    sign_in(boss, NEW, boss_mail, SECOND)
    boss.wait_for_url(NEW + "/app**")

    # The owner connects the company's sign-in
    boss.goto(NEW + "/app/team?tab=sso")
    boss.get_by_label("Domain", exact=True).fill(name)
    boss.get_by_role("button", name="Add domain").click()
    expect(boss.get_by_text(f"_quantumguard-sso.{name}", exact=True)).to_be_visible()
    look(boss, "sso-domain")
    boss.get_by_role("button", name="Check now").click()
    expect(boss.get_by_text(re.compile("did not find the TXT record|could not look up DNS"))).to_be_visible(timeout=30000)
    sql("UPDATE sso_domains SET verified_at = NOW() WHERE domain = %s", name)             # stands in for the DNS record
    boss.reload()
    expect(boss.get_by_text("Proven")).to_be_visible()
    for site in ("127.0.0.1", "localhost"):
        expect(boss.get_by_text(f"http://{site}:8099/auth/sso/callback")).to_be_visible()
    boss.get_by_label("Issuer address").fill(COMPANY), boss.get_by_label("Client ID").fill("qg-client"), boss.get_by_label("Client secret").fill("s3cret/with+signs")
    boss.get_by_role("button", name="Save connection").click()
    allow = boss.get_by_label("Allow company sign-in")
    expect(allow).to_be_visible()
    check("the secret does not come back", boss.get_by_label("Client secret").input_value() == "" and "s3cret" not in boss.content())
    allow.click()
    expect(allow).to_be_checked()
    expect(boss.get_by_label(re.compile("Require it for everyone"))).to_be_disabled()
    look(boss, "sso-ready")

    # An employee uses it at both addresses
    worker_mail = f"ann-{uuid.uuid4().hex[:6]}@{name}"
    boss.request.post(COMPANY + "/person", data={"sub": worker_mail, "email": worker_mail, "name": "Ann"})
    for number, site in enumerate((NEW, OLD)):
        ann = window()
        ann.goto(site + "/sign-in?next=/app/plan")
        ann.get_by_role("button", name="Use company sign-in").click()
        ann.get_by_label("Work e-mail").fill(worker_mail)
        if not number:
            look(ann, "sso-sign-in")
        ann.get_by_role("button", name="Continue").click()
        ann.get_by_role("link", name="Continue as Ann").click()
        ann.wait_for_url(site + "/app/plan")
        check(f"signed in at {site}", True)
    ann.goto(OLD + "/app/team")
    expect(ann.get_by_role("heading", name="Corp Ltd")).to_be_visible()
    check("an employee cannot see the connection", ann.get_by_role("tab", name="Company sign-in").count() == 0 and ann.get_by_role("link", name="Company sign-in").count() == 0)

    # Required for everyone but the owner
    boss.reload()
    boss.get_by_label(re.compile("Require it for everyone")).click()
    boss.get_by_role("button", name="Require it").click()
    expect(boss.get_by_label(re.compile("Require it for everyone"))).to_be_checked()
    ann.goto(OLD + "/app/plan")
    check("the owner stays signed in", "/app/team" in boss.url)

    # The risk report by e-mail
    sql("INSERT INTO scan_history (id, user_id, user_email, org_id, target, target_key, score, findings, scan_type, report) SELECT %s, u.id, u.email, o.id, 'app.zip', 'zip:app.zip', 88, 0, 'zip', %s FROM users u JOIN organizations o ON o.owner_id = u.id WHERE u.email = %s",
        str(uuid.uuid4()), json.dumps({"type": "code", "rules": 1, "findings": [], "findings_total": 0, "coverage": {"complete": True}, "accepted": []}), boss_mail)
    boss.goto(NEW + "/app/report")
    boss.get_by_label("By e-mail").select_option("week")
    expect(boss.get_by_text("The first report comes in one week")).to_be_visible()
    boss.reload()
    expect(boss.get_by_label("By e-mail")).to_have_value("week")
    look(boss, "report-mail")

    # A stranger's address, and an answer nobody asked for
    guest = window()
    guest.goto(NEW + "/sign-in")
    guest.get_by_role("button", name="Use company sign-in").click()
    guest.get_by_label("Work e-mail").fill("someone@unknown.example")
    guest.get_by_role("button", name="Continue").click()
    expect(guest.get_by_text("No company sign-in is set up for this address")).to_be_visible()
    guest.goto("http://localhost:8099/auth/sso/callback?state=made-up&code=made-up")
    expect(guest.get_by_text("started in another browser")).to_be_visible()
    look(guest, "sso-refused")
    browser.close()

print(f"{passed} checks passed, {len(problems)} problems")
for problem in problems:
    print("  ", problem)
sys.exit(bool(problems))
