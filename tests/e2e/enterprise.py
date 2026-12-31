"""The corporate product as a security team would use it: real program, real servers, real browser.

    sudo sh tests/e2e/enterprise.sh [folder for pictures]        starts everything, then runs this file
"""

import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import psycopg2
from playwright.sync_api import expect, sync_playwright

SITE, API = "http://127.0.0.1:3999", "http://127.0.0.1:8099"
SHOTS, HOME, TOOL = sys.argv[1] if len(sys.argv) > 1 else "/tmp/shots", Path(os.environ["COLLECTOR_HOME"]), os.environ["COLLECTOR"]
AXE, passed, problems = os.getenv("AXE", ""), 0, []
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


def tool(*words):
    return subprocess.run([TOOL, "-dir", str(HOME), *words], capture_output=True, text=True, timeout=60)


def look(page, name):
    page.wait_for_load_state("networkidle")
    for width in (375, 820, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        page.wait_for_timeout(150)
        check(f"{name} fits {width}", page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), str(page.evaluate("[document.documentElement.scrollWidth, [...document.querySelectorAll(\"main *\")].filter(e => e.getBoundingClientRect().right > innerWidth + 1).slice(0, 3).map(e => e.tagName + \":\" + e.className + \":\" + e.textContent.slice(0, 40)).join(\" | \")]")))
        page.screenshot(path=f"{SHOTS}/{name}-{width}.png", full_page=True)
    if AXE:
        page.evaluate(open(AXE).read())
        found = page.evaluate("axe.run({runOnly: ['wcag2a', 'wcag2aa', 'wcag21aa']}).then(r => r.violations.map(v => v.id + ': ' + v.nodes[0].target))")
        check(f"{name} accessibility", not found, json.dumps(found)[:300])


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])
    context = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=True)
    page = context.new_page()
    page.set_default_timeout(12000)
    page.on("pageerror", lambda e: problems.append(f"script error at {page.url}: {e}"))
    page.on("console", lambda m: problems.append(f"blocked at {page.url}: {m.text}") if "Content Security Policy" in m.text else None)
    sql("DELETE FROM collector_authority")              # sealed with the key of an earlier test run
    mail = f"ciso-{uuid.uuid4().hex[:8]}@example.com"
    page.goto(SITE + "/register")
    page.get_by_label("E-mail").fill(mail), page.get_by_label("Password").fill("correct horse battery")
    page.get_by_role("button", name="Create account").click()
    try:
        page.wait_for_url(SITE + "/app**")
    except Exception:
        page.screenshot(path=f"{SHOTS}/stuck.png")
        raise SystemExit(page.locator("main").inner_text()[:600])
    sql("UPDATE users SET email_verified_at = NOW(), name = 'Dana Smith' WHERE email = %s", mail)
    page.goto(SITE + "/app/estate")
    expect(page.get_by_role("link", name="Create an organization")).to_be_visible()
    page.goto(SITE + "/app/team")
    page.get_by_label("Name").fill("Lab Corporation (test network)")
    page.get_by_role("button", name="Create organization").click()
    expect(page.get_by_role("heading", name="Lab Corporation")).to_be_visible()

    # Every page is honest while there is nothing to show
    page.get_by_role("link", name="Network", exact=True).click()
    for name in ("Overview", "Inventory", "Certificates", "Evidence", "Executive report"):
        page.get_by_role("navigation", name="Corporate network").get_by_role("link", name=name, exact=True).click()
        expect(page.get_by_text("Nothing here yet")).to_be_visible()
        check(f"{name} shows no numbers", page.locator(".figures").count() == 0)
    look(page, "network-empty")
    page.get_by_role("link", name="Set up a collector").click()

    # Install a real collector with the code from the page
    page.get_by_label("Name of a new collector").fill("Head office")
    page.get_by_role("button", name="Add collector").click()
    code = page.locator("code.secret").inner_text()
    for system in ("Windows", "Docker", "Linux"):
        page.get_by_role("tab", name=system).click()
        check(f"{system} steps hold the code", code in page.locator("pre").first.inner_text())
    look(page, "collector-install")
    done = tool("enroll", code)
    check("the collector enrolled", done.returncode == 0, done.stderr)
    check("the code works once", tool("enroll", code).returncode != 0)
    program = subprocess.Popen([TOOL, "-dir", str(HOME), "run"], stdout=open(HOME / "log", "w"), stderr=subprocess.STDOUT)
    page.get_by_role("button", name="I have saved the code").click()
    for _ in range(40):
        page.reload()
        page.get_by_role("heading", name="Head office").wait_for()
        if page.get_by_text("Online", exact=True).count():
            break
        time.sleep(0.5)
    expect(page.get_by_text("networks 10.77.0.0/27; its own computer")).to_be_visible()
    check("the code is gone", code not in page.content())

    def finished(count):
        for _ in range(80):
            page.reload()
            page.get_by_role("heading", name="History").wait_for()
            if page.get_by_text("Finished", exact=True).count() == count:
                return True
            time.sleep(0.5)
        return False

    # A scan outside the local settings is refused, one inside works
    page.get_by_role("button", name="New scan").click() if page.get_by_role("button", name="New scan").count() else page.get_by_role("main").get_by_role("button", name="New scan").click()
    page.get_by_label("Networks").fill("192.168.7.0/24")
    page.get_by_label(re.compile("Our organization owns")).check()
    page.get_by_role("button", name="Start").click()
    expect(page.get_by_text("allow none of these networks")).to_be_visible()
    page.get_by_label("Networks").fill("8.8.8.0/24")
    page.get_by_role("button", name="Start").click()
    expect(page.get_by_text("is not a private network")).to_be_visible()
    look(page, "scan-form")
    page.get_by_label("Networks").fill("10.77.0.0/27")
    page.get_by_label("How often").select_option("weekly")
    page.get_by_role("button", name="Start").click()
    expect(page.get_by_text("The collector starts within")).to_be_visible()
    check("the network scan finished", finished(1))
    page.get_by_role("button", name="New scan").click()
    page.get_by_label("What to scan").select_option("computer")
    page.get_by_label(re.compile("Our organization owns")).check()
    page.get_by_role("button", name="Start").click()
    check("the computer scan finished", finished(2))
    expect(page.get_by_role("heading", name="Waiting and scheduled")).to_be_visible()
    look(page, "collectors")

    # The overview shows what is true of the lab
    page.goto(SITE + "/app/estate")
    expect(page.get_by_text("Old TLS versions accepted")).to_be_visible()
    figure = lambda name: page.locator(".figures div", has=page.get_by_text(name, exact=True)).locator("dd").inner_text()  # noqa: E731
    check("14 services", figure("Encrypted services").startswith("14"), figure("Encrypted services"))
    page.get_by_role("button", name="Details of Old TLS versions accepted").click()
    expect(page.get_by_text("10.77.0.12:443")).to_be_visible()
    page.get_by_label("Status").select_option("in_progress")
    expect(page.get_by_text("In the plan: 1 kind of finding")).to_be_visible()
    page.get_by_label("Owner").select_option(mail)
    page.get_by_label("Due").fill("2027-01-31")
    expect(page.get_by_text("Jan 31, 2027").first).to_be_visible()
    look(page, "network-overview")
    page.get_by_role("button", name="Hide Old TLS versions accepted").click()
    page.get_by_role("tab", name=re.compile("For quantum")).click()
    page.get_by_role("button", name="Details of Certificate uses a classical key").click()
    page.get_by_label("Status").select_option("accepted")
    page.get_by_role("dialog").get_by_role("button", name="Accept risk").click()
    expect(page.get_by_text("needs a reason and a review date")).to_be_visible()
    page.get_by_label("Status").select_option("accepted")
    page.get_by_label("Reason").fill("Our authority offers no ML-DSA yet"), page.get_by_label("Review on").fill("2027-06-30")
    page.get_by_role("dialog").get_by_role("button", name="Accept risk").click()
    expect(page.get_by_text("Accepted by Dana Smith")).to_be_visible()
    check("the quantum tab is in the address", "show=quantum" in page.url)
    page.reload()
    expect(page.get_by_role("tab", name=re.compile("For quantum"))).to_have_attribute("aria-selected", "true")

    # Inventory: filters, search, downloads
    page.goto(SITE + "/app/estate/inventory")
    page.get_by_label("Kind").select_option("ssh")
    expect(page.get_by_text("3 items")).to_be_visible()
    page.get_by_label("Kind").select_option("")
    page.get_by_label("Search", exact=True).fill("printer")
    page.get_by_role("main").get_by_role("button", name="Search").click()
    expect(page.get_by_text("Certificate key too short").first).to_be_visible()
    page.go_back()
    expect(page.get_by_role("tab", name=re.compile("For quantum"))).to_have_attribute("aria-selected", "true")      # filters add no steps to Back
    page.goto(SITE + "/app/estate/inventory?rule=tls_old")
    expect(page.get_by_text("2 items")).to_be_visible()
    page.get_by_role("button", name="Show everything").click()
    with page.expect_download() as file:
        page.get_by_role("button", name="Download CBOM").click()
    bom = json.load(open(file.value.path()))
    check("the CBOM has the services", sum(c["name"].startswith(("TLS at", "SSH at")) for c in bom["components"]) == 14)
    with page.expect_download() as file:
        page.get_by_role("button", name="Download as CSV").click()
    text = open(file.value.path()).read()
    check("the CSV has the findings", "10.77.0.12:443" in text and "Old TLS versions accepted" in text and "PRIVATE KEY-----" not in text)
    look(page, "inventory")

    page.goto(SITE + "/app/estate/certificates")
    check("the expired one comes first", "forgotten" in page.locator("tbody tr").first.inner_text())
    look(page, "certificates")
    page.goto(SITE + "/app/estate/evidence")
    expect(page.get_by_text("It does not say that you meet a standard")).to_be_visible()
    check("the person who authorized is in the evidence", page.get_by_text("Dana Smith").count() >= 2)
    with page.expect_download():
        page.get_by_role("button", name="Download as CSV").click()
    look(page, "evidence")
    page.goto(SITE + "/app/estate/report")
    expect(page.get_by_text("already protect traffic against future quantum computers")).to_be_visible()
    look(page, "executive-report")
    page.pdf(path=f"{SHOTS}/executive-report.pdf", format="Letter", margin={"top": "15mm", "bottom": "15mm", "left": "14mm", "right": "14mm"})

    # Integrations: a wrong token is reported as a problem, not hidden
    page.goto(SITE + "/app/estate/integrations")
    page.get_by_role("button", name="Connect Webhook").click()
    page.get_by_label("Address").fill("http://127.0.0.1:9"), page.get_by_label("Signing secret").fill("abc")
    page.get_by_role("button", name="Save").click()
    expect(page.get_by_text("Not tested")).to_be_visible()
    page.get_by_role("button", name="Send a test").click()
    expect(page.get_by_text("Problem", exact=True)).to_be_visible()
    look(page, "integrations")
    page.get_by_role("button", name="Remove").click()
    page.get_by_role("dialog").get_by_role("button", name="Remove").click()
    expect(page.get_by_text("Removed, with its token")).to_be_visible()

    # Stop, resume, revoke
    page.goto(SITE + "/app/estate/collectors")
    page.get_by_role("button", name="Stop every scan now").click()
    expect(page.get_by_text("Emergency stop since")).to_be_visible()
    look(page, "stopped")
    page.get_by_role("button", name="Allow scans again").click()
    expect(page.get_by_role("button", name="Stop every scan now")).to_be_visible()
    page.get_by_role("button", name="Cancel", exact=True).click()
    expect(page.get_by_role("heading", name="Waiting and scheduled")).to_have_count(0)
    page.get_by_role("button", name="Revoke").click()
    page.get_by_role("dialog").get_by_role("button", name="Revoke collector").click()
    expect(page.get_by_text("Revoked", exact=True)).to_be_visible()
    check("the program ended by itself", program.wait(30) == 3)
    check("its key is deleted", not (HOME / "identity.json").exists())
    page.get_by_role("button", name="Delete").click()
    page.get_by_role("dialog").get_by_role("button", name="Delete collector").click()
    expect(page.get_by_role("heading", name="Head office")).to_have_count(0)
    page.goto(SITE + "/app/estate")
    expect(page.get_by_text("Nothing here yet")).to_be_visible()
    for path in ("collectors", "readiness"):
        page.goto(f"{SITE}/docs#{path}")
        expect(page.locator(f"#{path}")).to_be_visible()
    browser.close()

print(f"{passed} checks passed, {len(problems)} problems")
for problem in problems:
    print("  ", problem)
sys.exit(bool(problems))
