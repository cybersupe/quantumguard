"""The main journeys in a real browser. Needs the API on :8099 and tests/e2e/serve.py on :3999.

    python tests/e2e/journey.py [folder for screenshots]
Set AXE to the path of axe.min.js to add accessibility checks.
"""
import atexit
import json
import os
import re
import sys
import uuid

import psycopg2
from playwright.sync_api import expect, sync_playwright

SITE, SHOTS = "http://127.0.0.1:3999", sys.argv[1] if len(sys.argv) > 1 else "/tmp/shots"
PUBLIC = ["/", "/platform", "/solutions", "/pricing", "/resources", "/docs", "/academy", "/about", "/careers", "/contact", "/security", "/privacy", "/terms", "/acceptable-use", "/status", "/sign-in", "/register", "/forgot-password", "/demo", "/app/scan"]
INSIDE = ["/app", "/app/scans", "/app/inventory", "/app/plan", "/app/assets", "/app/alerts", "/app/report", "/app/support", "/app/team", "/app/settings"]
problems, passed = [], []
os.makedirs(SHOTS, exist_ok=True)


def check(name, ok, detail=""):
    (passed if ok else problems).append(f"{name} {detail}".strip())


def look(page, path, label):
    """No script errors, no sideways scrolling, one heading, no serious accessibility problems."""
    page.goto(SITE + path)
    page.wait_for_load_state("networkidle")
    check(f"{label} {path} width", page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"))
    check(f"{label} {path} h1", page.locator("h1").count() == 1, str(page.locator("h1").count()))
    page.screenshot(path=f"{SHOTS}/{label}{path.replace('/', '_')}.png", full_page=True)
    if os.getenv("AXE"):
        page.evaluate(open(os.environ["AXE"]).read())
        for v in page.evaluate("axe.run(document, {runOnly: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']}).then(r => r.violations.map(v => [v.id, v.impact, v.nodes.length, v.nodes[0].target.join(' ')]))"):
            check(f"{label} {path} accessibility", False, str(v))


def report():
    print(f"{len(passed)} checks passed, {len(problems)} problems")
    for problem in dict.fromkeys(problems):
        print(" -", problem)


atexit.register(report)
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])

    def tab(width=1280, height=860):
        page = browser.new_context(viewport={"width": width, "height": height}, accept_downloads=True).new_page()
        page.set_default_timeout(15000)
        page.on("pageerror", lambda e: problems.append(f"script error at {page.url}: {e}"))
        page.on("console", lambda m: problems.append(f"console at {page.url}: {m.text[:300]}") if m.type == "error" and "Failed to load resource" not in m.text else None)
        return page

    for label, size in (("wide", (1280, 860)), ("tablet", (820, 1100)), ("phone", (390, 844))):
        page = tab(*size)
        for path in PUBLIC:
            look(page, path, label)
        page.goto(SITE + "/demo")
        page.get_by_role("button", name="Open the demo").click()
        page.wait_for_url("**/app")
        for path in INSIDE:
            look(page, path, label + "-demo")

    # every internal link on the public pages leads somewhere real
    page, links = tab(), set()
    for path in PUBLIC:
        page.goto(SITE + path)
        links |= {a.split("#")[0].split("?")[0] for a in page.eval_on_selector_all("a[href^='/']", "e => e.map(a => a.getAttribute('href'))")}
    for link in sorted(links):
        page.goto(SITE + link)
        check(f"link {link}", "There is no page here" not in page.inner_text("body"))

    # the menu on small screens says what it is and opens
    small = tab(820, 1100)
    small.goto(SITE + "/demo")
    small.get_by_role("button", name="Open the demo").click()
    small.wait_for_url("**/app")
    expect(small.get_by_role("heading", name="Findings")).to_be_visible()
    menu = small.get_by_role("button", name="Menu", exact=True)
    check("the menu label can be read", menu.evaluate("e => getComputedStyle(e).color !== getComputedStyle(e.closest('header')).backgroundColor"))
    menu.click()
    small.screenshot(path=f"{SHOTS}/tablet-menu.png")
    small.get_by_role("link", name="Inventory").click()
    expect(small.get_by_role("heading", name="Cryptographic inventory")).to_be_visible()

    # demo: comparison shows two fixes, report prints, nothing can be changed
    page.goto(SITE + "/demo")
    page.get_by_role("button", name="Open the demo").click()
    page.wait_for_url("**/app")
    page.goto(SITE + "/app/scans")
    page.get_by_role("link", name="sample/web-shop").first.click()
    page.get_by_label("Compare with").select_option(index=1)
    expect(page.get_by_text("Fixed since then")).to_be_visible()
    check("demo comparison", re.search(r"Fixed\s+2", page.inner_text("main")) is not None)
    page.screenshot(path=f"{SHOTS}/compare.png", full_page=True)
    page.goto(SITE + "/app/plan")
    check("demo is read-only", page.locator("main select").count() == 0)

    # a person signs up, scans, plans, invites, and leaves
    page, email = tab(), f"e2e-{uuid.uuid4().hex[:8]}@example.com"
    page.goto(SITE + "/app/plan")
    page.get_by_role("link", name="Sign in").click()
    page.get_by_role("link", name="Create an account").click()
    expect(page.get_by_role("heading", name="Create your account")).to_be_visible()
    page.get_by_label("E-mail").fill(email)
    page.get_by_label("Password").fill("correct horse battery")
    page.get_by_role("button", name="Create account").click()
    page.wait_for_url("**/app/plan")
    check("returns to the page asked for", True)
    cookies = [c for c in page.context.cookies() if "session" in c["name"]]
    check("the session is in one cookie that scripts cannot read", len(cookies) == 1 and cookies[0]["httpOnly"] and cookies[0]["sameSite"] == "Strict", str(cookies)[:200])
    readable = page.evaluate("JSON.stringify([{...localStorage}, {...sessionStorage}, document.cookie])")
    check("scripts find no token anywhere", cookies[0]["value"][:20] not in readable and "eyJ" not in readable, readable[:200])
    policy = page.request.get(SITE + "/").headers["content-security-policy"]
    check("the real security policy is in force", "connect-src 'self' http://127.0.0.1:8099 " in policy, policy[:200])
    page.get_by_role("link", name="Create an organization").click()
    expect(page.get_by_text("needs a confirmed e-mail address")).to_be_visible()
    check("unconfirmed people cannot create an organization", page.get_by_role("button", name="Create organization").count() == 0)
    page.screenshot(path=f"{SHOTS}/unconfirmed.png", full_page=True)
    db = psycopg2.connect(os.environ["DATABASE_URL"])
    with db, db.cursor() as cur:                       # stands in for the link in the e-mail, which tests/test_platform.py covers
        cur.execute("UPDATE users SET email_verified_at = NOW() WHERE email = %s", (email,))
    page.reload()
    page.get_by_label("Name").fill("E2E Ltd")
    page.get_by_role("button", name="Create organization").click()
    expect(page.get_by_role("heading", name="E2E Ltd")).to_be_visible()
    page.get_by_label("E-mail").fill("colleague@example.com")
    page.get_by_role("button", name="Invite").click()
    expect(page.get_by_text("Invited, not joined yet")).to_be_visible()
    page.get_by_role("tab", name="API keys").click()
    page.get_by_label("Name").fill("Build server")
    with db, db.cursor() as cur:                       # as if the sign-in were an hour old: a sensitive step asks again
        cur.execute("UPDATE sessions SET auth_at = NOW() - INTERVAL '1 hour' WHERE user_id = (SELECT id FROM users WHERE email = %s)", (email,))
    page.get_by_role("button", name="Create key").click()
    asked = page.get_by_role("dialog", name="Confirm that it is you")
    asked.get_by_role("button", name="Cancel").click()
    expect(page.get_by_text("Nothing was changed")).to_be_visible()
    page.get_by_role("button", name="Create key").click()
    asked.get_by_label("Password").fill("wrong password")
    asked.get_by_role("button", name="Confirm", exact=True).click()
    expect(asked.get_by_text("That password is not right")).to_be_visible()
    page.screenshot(path=f"{SHOTS}/confirm.png")
    asked.get_by_label("Password").fill("correct horse battery")
    asked.get_by_role("button", name="Confirm", exact=True).click()
    expect(page.get_by_text("Copy this key now")).to_be_visible()
    page.get_by_role("tab", name="Audit log").click()
    expect(page.get_by_text("apikey.create")).to_be_visible()

    page.goto(SITE + "/app/scan?check=zip")
    import io
    import zipfile
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("shop/a.py", "k = RSA.generate(3072)\nh = hashlib.md5(x)\nc = AESGCM(key)\n")
        z.writestr("shop/Pay.java", 'class Pay { static final String ALG = "R" + "SA"; void a() throws Exception { KeyPairGenerator.getInstance(ALG); Cipher.getInstance(System.getenv("C")); } }')
    first = buffer.getvalue()
    page.get_by_label("ZIP file").set_input_files({"name": "shop.zip", "mimeType": "application/zip", "buffer": first})
    page.get_by_label("I own this").check()
    page.get_by_role("button", name="Start scan").click()
    page.wait_for_url(re.compile(r"/app/scans/[0-9a-f-]+$"))
    expect(page.get_by_role("cell", name="a.py:1", exact=False).first).to_be_visible()
    check("an indirect name is worked out", 'works out to KeyPairGenerator.getInstance("RSA")' in page.inner_text("main"))
    page.get_by_text("we could not tell which algorithm").click()
    check("a call we cannot follow is listed", "Pay.java:1 Cipher.getInstance" in page.inner_text("main"))
    page.screenshot(path=f"{SHOTS}/indirect.png", full_page=True)
    with page.expect_download() as d:
        page.get_by_role("button", name="Download CSV").click()
    check("csv", "RSA" in open(d.value.path()).read())
    with page.expect_download() as d:
        page.get_by_role("button", name="Download CBOM").click()
    check("cbom", {c["name"] for c in json.load(open(d.value.path()))["components"]} == {"RSA", "MD5", "AES-GCM"})
    page.get_by_role("button", name="Add to migration plan").click()
    expect(page.get_by_text("Added 2 tasks")).to_be_visible()
    page.goto(SITE + "/app/plan")
    page.get_by_label("Status of RSA").select_option("in_progress")
    expect(page.get_by_label("Status of RSA")).to_have_value("in_progress")
    page.get_by_label("Due date").first.fill("2027-06-30")
    page.reload()
    expect(page.get_by_label("Status of RSA")).to_have_value("in_progress")
    page.screenshot(path=f"{SHOTS}/plan.png", full_page=True)
    # a second scan that cannot read everything must not look like progress
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("shop/a.py", "k = RSA.generate(3072)\nh = hashlib.md5(x)\n" + "\n" * (1024 * 1024))
        z.writestr("shop/b.py", "x = 1\n")
    page.goto(SITE + "/app/scan?check=zip")
    page.get_by_label("ZIP file").set_input_files({"name": "shop.zip", "mimeType": "application/zip", "buffer": buffer.getvalue()})
    page.get_by_label("I own this").check()
    page.get_by_role("button", name="Start scan").click()
    page.wait_for_url(re.compile(r"/app/scans/[0-9a-f-]+$"))
    expect(page.get_by_text("This scan is not complete.")).to_be_visible()
    page.get_by_text("Files not read or only partly read").click()
    check("names the file that was not read", "a.py: larger than 1 MB" in page.inner_text("main"))
    check("the score is shown as a limit", "At most 100" in page.inner_text("main"))
    check("does not call it clean", "not proof that none exist" not in page.inner_text("main"))
    page.screenshot(path=f"{SHOTS}/partial.png", full_page=True)
    page.get_by_label("Compare with").select_option(index=1)
    expect(page.get_by_role("heading", name="Not compared")).to_be_visible()
    page.screenshot(path=f"{SHOTS}/not-compared.png", full_page=True)
    page.goto(SITE + "/app/plan")
    expect(page.get_by_text("Partial scan").first).to_be_visible()
    page.goto(SITE + "/app/inventory")
    expect(page.get_by_text("did not cover everything in: shop.zip")).to_be_visible()
    other = tab()
    other.goto(SITE + "/verify-email#token=" + "x" * 43)
    expect(other.get_by_role("link", name="Sign in").last).to_be_visible()
    expect(other.get_by_text("Nothing will happen")).to_be_visible()
    check("the token leaves the address bar", "token" not in other.url)
    page.goto(SITE + "/app/scan?check=zip")
    page.get_by_label("ZIP file").set_input_files({"name": "shop.zip", "mimeType": "application/zip", "buffer": first})
    page.get_by_label("I own this").check()
    page.get_by_role("button", name="Start scan").click()
    page.wait_for_url(re.compile(r"/app/scans/[0-9a-f-]+$"))
    page.goto(SITE + "/app/inventory")
    page.get_by_role("button", name="Where").first.click()
    page.screenshot(path=f"{SHOTS}/inventory.png", full_page=True)
    page.goto(SITE + "/app/assets")
    page.get_by_label("Domain name").fill("example.com")
    page.get_by_role("button", name="Add asset").click()
    expect(page.get_by_text("_quantumguard.example.com")).to_be_visible()
    page.screenshot(path=f"{SHOTS}/assets.png", full_page=True)
    page.goto(SITE + "/app/settings")
    expect(page.get_by_text("This device")).to_be_visible()
    page.get_by_label("Your password").fill("correct horse battery")
    page.get_by_role("button", name="Set up").click()
    expect(page.get_by_alt_text("QR code for your authenticator app")).to_be_visible()
    secret = re.search(r"Enter this key: (\w+)", page.inner_text("main")).group(1)
    os.environ.setdefault("JWT_SECRET_KEY", "x" * 40)
    import time
    sys.path.insert(0, os.getcwd())
    from core import totp
    page.get_by_label("Code from the app").fill(totp.code_at(secret, int(time.time()) // 30 - 1))
    page.get_by_role("button", name="Turn on").click()
    expect(page.get_by_text("Save these recovery codes")).to_be_visible()
    old = page.context.cookies()
    page.get_by_role("button", name="account menu").click()
    page.get_by_role("button", name="Sign out", exact=True).click()
    page.wait_for_url(SITE + "/")
    thief = browser.new_context()
    thief.add_cookies(old)
    check("a copied cookie is dead after signing out", thief.request.get("http://127.0.0.1:8099/auth/me", headers={"X-QG-Client": "web"}).status == 401)
    page.goto(SITE + "/sign-in")
    page.get_by_label("E-mail").fill(email)
    page.get_by_label("Password").fill("wrong password")
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_text("Incorrect email or password")).to_be_visible()
    page.get_by_label("Password").fill("correct horse battery")
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.get_by_label("Code from your authenticator app").fill(totp.code_at(secret, int(time.time()) // 30))
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.wait_for_url("**/app")
    expect(page.get_by_role("heading", level=1, name="One thing to fix now.")).to_be_visible()
    page.get_by_role("button", name=re.compile("^RSA")).click()
    expect(page.get_by_role("heading", name="Replace RSA with")).to_be_visible()
    page.get_by_role("button", name="Add to plan").click()
    expect(page.get_by_text("already in your plan")).to_be_visible()
    page.get_by_label("Search scans").fill("no-such-project")
    page.get_by_label("Search scans").press("Enter")
    expect(page.get_by_text("No scan matches.")).to_be_visible()
    page.get_by_label("Search scans").fill("shop")
    page.get_by_label("Search scans").press("Enter")
    expect(page.get_by_role("link", name="shop.zip").first).to_be_visible()
    page.goto(SITE + "/app")
    expect(page.get_by_role("heading", name="Findings")).to_be_visible()
    page.screenshot(path=f"{SHOTS}/overview.png", full_page=True)
    page.goto(SITE + "/app/settings")
    page.get_by_label(f"Type {email} to confirm").fill(email)
    page.get_by_label("Password", exact=True).last.fill("correct horse battery")
    page.get_by_role("button", name="Delete my account").click()
    page.wait_for_url(SITE + "/")
    check("whole journey", True)

    page.goto(SITE + "/contact")
    page.get_by_label("Name").fill("Ann")
    page.get_by_label("E-mail").fill("ann@example.com")
    page.get_by_role("button", name="Send").click()
    expect(page.get_by_text("Thank you. We have your message")).to_be_visible()
    page.goto(SITE + "/sign-in?next=//evil.example")
    check("open redirect refused", "evil" not in page.evaluate("document.body.innerHTML"))
    browser.close()

sys.exit(bool(problems))
