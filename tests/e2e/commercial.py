"""Support, accepted risks, the risk report, the audit export, the plan page and the status page, used in a browser.

Start the service and the site as for journey.py, with PLATFORM_ADMIN_EMAILS=admin@example.com. Then: python tests/e2e/commercial.py [folder for pictures]
"""

import io
import json
import os
import sys
import uuid
import zipfile

import psycopg2
from playwright.sync_api import expect, sync_playwright

SITE, SHOTS = os.getenv("SITE", "http://127.0.0.1:3999"), sys.argv[1] if len(sys.argv) > 1 else "/tmp/shots"
AXE, PASSWORD = os.getenv("AXE", ""), "correct horse battery"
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


def look(page, name):
    """A picture, no sideways scrolling, and the accessibility rules."""
    page.wait_for_load_state("networkidle")
    for width in (375, 820, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(150)
        check(f"{name} fits {width}", page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), str(page.evaluate("document.documentElement.scrollWidth")))
        page.screenshot(path=f"{SHOTS}/{name}-{width}.png", full_page=True)
    if AXE:
        page.evaluate(open(AXE).read())
        found = page.evaluate("axe.run({runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa']}).then(r => r.violations.map(v => v.id + ': ' + v.nodes[0].target))")
        check(f"{name} accessibility", not found, json.dumps(found)[:300])


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])

    def person(email):
        page = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True).new_page()
        page.set_default_timeout(12000)
        page.on("pageerror", lambda e: problems.append(f"script error at {page.url}: {e}"))
        page.goto(SITE + "/register")
        page.get_by_label("E-mail").fill(email)
        page.get_by_label("Password").fill(PASSWORD)
        page.get_by_role("button", name="Create account").click()
        page.wait_for_url("**/app**")
        sql("UPDATE users SET email_verified_at = NOW() WHERE email = %s", email)
        return page

    owner = person(f"owner-{uuid.uuid4().hex[:8]}@example.com")
    owner.goto(SITE + "/app/report")
    expect(owner.get_by_text("belong to an organization")).to_be_visible()
    owner.goto(SITE + "/app/team")
    owner.get_by_label("Name").fill("Report Ltd")
    owner.get_by_role("button", name="Create organization").click()
    expect(owner.get_by_role("heading", name="Report Ltd")).to_be_visible()
    owner.goto(SITE + "/app/report")
    expect(owner.get_by_text("There are none yet")).to_be_visible()

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("app/keys.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        z.writestr("app/sums.py", "import hashlib\nhashlib.md5(b'x').hexdigest()\n")
    owner.goto(SITE + "/app/scan?check=zip")
    owner.get_by_label("ZIP file").set_input_files({"name": "billing-service.zip", "mimeType": "application/zip", "buffer": data.getvalue()})
    owner.get_by_label("I own this").check()
    owner.get_by_role("button", name="Start scan").click()
    owner.wait_for_url("**/app/scans/*")
    owner.get_by_role("button", name="Add to migration plan").click()
    expect(owner.get_by_text("Added 2 tasks")).to_be_visible()

    # accepting a risk asks why and until when; Cancel changes nothing
    owner.goto(SITE + "/app/plan")
    status = owner.get_by_label("Status of RSA")
    status.select_option("accepted")
    owner.get_by_role("button", name="Cancel").click()
    expect(owner.locator("dialog")).to_have_count(0)
    check("cancelling leaves the task as it was", status.input_value() == "open")
    status.select_option("accepted")
    owner.get_by_role("button", name="Accept risk").click()
    check("a reason is required", owner.locator("dialog[open]").count() == 1)
    owner.get_by_label("Reason").fill("The gateway is switched off in March.")
    owner.screenshot(path=f"{SHOTS}/accept.png")
    owner.get_by_role("button", name="Accept risk").click()
    expect(owner.get_by_label("Status of RSA")).to_have_count(0)            # moved to "Finished"
    owner.get_by_label("Due date").first.fill("2026-01-05")
    owner.wait_for_load_state("networkidle")

    owner.goto(SITE + "/app/report")
    expect(owner.get_by_role("heading", name="One thing to fix now.")).to_be_visible()
    text = owner.inner_text("main")
    check("the report shows the accepted risk, its reason and the late task", "The gateway is switched off in March." in text and "Jan 5, 2026" in text)
    with owner.expect_download() as d:
        owner.get_by_role("button", name="Download as CSV").click()
    check("the report downloads", "billing-service.zip" in open(d.value.path(), encoding="utf-8-sig").read())
    look(owner, "report")
    owner.set_viewport_size({"width": 1280, "height": 900})

    # audit log
    owner.goto(SITE + "/app/team?tab=log")
    owner.get_by_label("Event").select_option("plan.")
    expect(owner.get_by_role("cell", name="org.create")).to_have_count(0)
    expect(owner.get_by_role("cell", name="plan.status").first).to_be_visible()
    with owner.expect_download() as d:
        owner.get_by_role("button", name="Download as CSV").click()
    check("the audit log downloads whole, whatever the filter", "org.create" in open(d.value.path(), encoding="utf-8-sig").read())
    look(owner, "log")

    # plan: nothing to buy in the beta
    owner.goto(SITE + "/app/team?tab=plan")
    expect(owner.get_by_text("there is nothing to buy")).to_be_visible()
    check("no way to pay during the beta", owner.get_by_role("button", name="Continue to payment").count() == 0)
    look(owner, "plan")
    # the same page when a plan is on sale. The service side is covered in tests/test_commercial.py
    sale = {"plan": "free", "name": "Free beta", "scans_a_day": 100, "assets": 25, "used": {"members": 1, "assets": 0, "scans_30_days": 1, "api_keys": 0}, "status": None, "period_end": None, "ends": False,
            "on_sale": True, "team": {"name": "Team", "scans_a_day": 1000, "assets": 250}, "price": {"amount": 12300, "currency": "usd", "interval": "month"}, "can_manage": True, "has_customer": False}
    owner.route("**/org/subscription", lambda r: r.fulfill(json=sale, headers={"Access-Control-Allow-Origin": SITE, "Access-Control-Allow-Credentials": "true"}))
    owner.reload()
    expect(owner.get_by_text("$123.00 a month")).to_be_visible()
    owner.route("**/org/subscription/checkout", lambda r: r.fulfill(status=503, json={"detail": "Payment page not reached."}, headers={"Access-Control-Allow-Origin": SITE, "Access-Control-Allow-Credentials": "true"}))
    owner.get_by_role("button", name="Continue to payment").click()
    expect(owner.get_by_role("alert").filter(has_text="Payment page not reached.")).to_be_visible()
    owner.unroute("**/org/subscription"), owner.unroute("**/org/subscription/checkout")

    # support, both sides
    owner.goto(SITE + "/app")
    owner.locator(".account > button").click()
    owner.get_by_role("link", name="Support").click()
    owner.get_by_label("Subject").fill("Large repository")
    owner.get_by_label("Message").fill("The scan stops.\n<b>Can I split it?</b>")
    owner.get_by_role("button", name="Send request").click()
    owner.wait_for_url("**/app/support/*")
    expect(owner.get_by_text("<b>Can I split it?</b>")).to_be_visible()             # shown as text, never as HTML
    sql("DELETE FROM users WHERE email = 'admin@example.com'")
    staff = person("admin@example.com")
    staff.goto(SITE + "/app/admin")
    expect(staff.get_by_text("Turn on two-step sign-in").first).to_be_visible()
    sql("UPDATE users SET mfa_password_hash = hashed_password, hashed_password = '$5$rounds=535000$MT8NwxbzoCmeOXob$cgJVqtZTDnAMbjg4meAGwiPo7WyspJ5eLG3biCzU0z2', totp_enabled_at = NOW() WHERE email = 'admin@example.com'")
    staff.reload()
    staff.get_by_role("button", name="Large repository").first.click()
    staff.get_by_label("Your message").fill("Yes. Upload each folder as its own ZIP file.")
    staff.get_by_role("button", name="Send answer").click()
    expect(staff.get_by_text("Yes. Upload each folder")).to_be_visible()
    look(staff, "staff")
    owner.reload()
    expect(owner.get_by_text("Yes. Upload each folder")).to_be_visible()
    check("the customer sees the team, not a person's address", "admin@example.com" not in owner.inner_text("main") and "QuantumGuard support" in owner.inner_text("main"))
    look(owner, "ticket")
    owner.get_by_role("button", name="Close request").click()
    expect(owner.get_by_text("Closed. Write again")).to_be_visible()
    owner.get_by_role("link", name="All requests").click()
    look(owner, "support")

    # status page: true when the service answers and when it does not
    page = browser.new_page()
    page.goto(SITE + "/status")
    expect(page.get_by_text("The database answers")).to_be_visible()
    look(page, "status")
    page.route("**/health", lambda r: r.abort())
    page.get_by_role("button", name="Check again").click()
    expect(page.get_by_text("Not working")).to_be_visible()
    expect(page.get_by_text("Unknown")).to_be_visible()
    sql("DELETE FROM users WHERE email = 'admin@example.com'")
    browser.close()

print(f"{passed} checks passed, {len(problems)} problems")
print("\n".join(f" - {x}" for x in problems))
sys.exit(bool(problems))
