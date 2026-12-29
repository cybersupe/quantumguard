"""Moving around like a customer: Back, Forward, Refresh, direct links, expired sessions, an unreachable service,
and a click on every control of every page. Needs the same two servers as journey.py.

    python tests/e2e/navigation.py [folder for screenshots]
"""
import io
import os
import re
import subprocess
import sys
import time
import traceback
import uuid
import zipfile

import psycopg2
from playwright.sync_api import Error, expect, sync_playwright

SITE, API, SHOTS = "http://127.0.0.1:3999", "http://127.0.0.1:8099", sys.argv[1] if len(sys.argv) > 1 else "/tmp/shots"
PUBLIC = ["/", "/platform", "/solutions", "/pricing", "/resources", "/docs", "/academy", "/about", "/careers", "/contact", "/security", "/privacy", "/terms", "/acceptable-use", "/status", "/sign-in", "/register", "/forgot-password", "/demo", "/app/scan"]
INSIDE = {"/app": None, "/app/scan": "New scan", "/app/scans": "Scans", "/app/inventory": "Cryptographic inventory", "/app/plan": "Migration plan", "/app/assets": "Assets", "/app/alerts": "Alerts", "/app/report": None, "/app/support": "Support", "/app/team": None, "/app/settings": "Settings"}
problems, passed, clicked = [], [], 0
os.makedirs(SHOTS, exist_ok=True)


def check(name, ok, detail=""):
    (passed if ok else problems).append(f"{name} {detail}".strip())
    return ok


def soon(page, script, ms=6000):
    """True when the script becomes true in time. Asked from outside, because the site's own policy forbids eval."""
    until = time.monotonic() + ms / 1000
    while time.monotonic() < until:
        try:
            if page.evaluate(script):
                return True
        except Error:                                                   # between two pages
            pass
        page.wait_for_timeout(100)
    return False


def part(name):
    """One broken journey must not hide the next one."""
    def wrap(fn):
        def run(*a):
            try:
                return fn(*a)
            except Exception as e:  # noqa: BLE001
                line = [f.lineno for f in traceback.extract_tb(e.__traceback__) if f.filename == __file__][-1]
                check(name, False, f"stopped at line {line}: {str(e).splitlines()[0][:220]}")
        return run
    return wrap


def shop(extra=""):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("shop/a.py", "k = RSA.generate(3072)\nh = hashlib.md5(x)\nc = AESGCM(key)\n" + extra)
    return data.getvalue()


def scan_zip(page, name, data):
    page.goto(SITE + "/app/scan?check=zip")
    page.get_by_label("ZIP file").set_input_files({"name": name, "mimeType": "application/zip", "buffer": data})
    page.get_by_label("I own this").check()
    page.get_by_role("button", name="Start scan").click()


def open_demo(page):
    page.goto(SITE + "/demo")
    page.get_by_role("button", name="Open the demo").click()
    page.wait_for_url("**/app")
    expect(page.get_by_role("heading", name="Findings")).to_be_visible()


@part("public pages: back and forward")
def public_history(page):
    page.goto(SITE + "/")
    page.evaluate("window.scrollTo(0, 900)")
    page.wait_for_timeout(300)
    page.get_by_label("Main", exact=True).get_by_role("link", name="Platform").evaluate("e => e.click()")
    page.wait_for_url("**/platform")
    check("a new page starts at the top", soon(page, "scrollY === 0"))
    page.go_back()
    check("Back returns to the home page", soon(page, "location.pathname === '/' && !!document.querySelector('h1')"))
    check("Back returns to the same place on the home page", soon(page, "Math.abs(scrollY - 900) < 60"), str(page.evaluate("scrollY")))
    page.go_forward()
    check("Forward works", soon(page, "location.pathname === '/platform'"))
    page.goto(SITE + "/docs")
    page.get_by_role("link", name="What it cannot see").click()
    check("a link inside a page moves to its section", soon(page, "Math.abs(document.getElementById('limits').getBoundingClientRect().top) < 200"))
    page.go_back()
    check("Back undoes the jump", soon(page, "scrollY < 200"), str(page.evaluate("scrollY")))


@part("tools: open one and come back")
def tools(page):
    """The customer's report: open a tool, press Back, land where you came from."""
    for label in ("Domain", "ZIP file", "Dependencies", "Hardcoded choices"):
        page.goto(SITE + "/")
        page.locator("a[href^='/app/scan']").first.click()
        page.wait_for_url("**/app/scan**")
        page.get_by_role("tab", name=label).click()
        check(f"{label}: has its own address", "check=" in page.url)
        page.reload()
        expect(page.get_by_role("tab", name=label)).to_have_attribute("aria-selected", "true")
        page.go_back()
        page.wait_for_timeout(200)
        if "/app/scan" in page.url:
            check(f"{label}: Back shows the tool that was open before", page.get_by_role("tab", name="Repository").get_attribute("aria-selected") == "true")
            page.go_back()
        check(f"{label}: Back reaches the home page", soon(page, "location.pathname === '/'"), page.url)
    page.goto(SITE + "/app/scan")
    expect(page.get_by_role("heading", name="New scan")).to_be_visible()
    if page.get_by_role("button", name="Menu", exact=True).is_visible():
        page.get_by_role("button", name="Menu", exact=True).click()
    check("the scan page has a way home without the browser's buttons", page.locator("header").get_by_role("link", name="Home", exact=True).count() == 1)
    page.locator("header .logo").click()
    check("the logo goes home", soon(page, "location.pathname === '/'"))


@part("tools: Back during a scan")
def busy_tool(page):
    page.route("**/analyze-tls", lambda r: None)                       # never answers
    page.goto(SITE + "/app/scan")
    page.get_by_role("tab", name="Domain").click()
    page.get_by_label("Domain", exact=True).fill("example.com")
    page.get_by_label("I own this").check()
    page.get_by_role("button", name="Start scan").click()
    expect(page.get_by_text("Scanning,")).to_be_visible()
    page.go_back()
    page.wait_for_timeout(400)
    check("Back during a scan does not leave it running under another tool", page.get_by_text("Scanning,").count() == 0)
    check("Back does not carry the input to another tool", page.get_by_label("GitHub repository").input_value() == "")
    page.unroute("**/analyze-tls")


@part("a result without an account")
def visitor_result(page):
    scan_zip(page, "visitor.zip", shop())
    expect(page.get_by_role("heading", name="Findings", exact=True)).to_be_visible(timeout=30000)
    with page.expect_download() as d:
        page.get_by_role("button", name="Download CSV").click()
    check("a visitor can download the findings", "RSA" in open(d.value.path()).read())
    page.get_by_role("link", name="Create a free account").last.click()
    expect(page.get_by_role("heading", name="Create your account")).to_be_visible()
    page.go_back()
    page.wait_for_url("**/app/scan**")
    expect(page.get_by_role("heading", name="New scan")).to_be_visible()
    check("Back still shows a visitor's result", soon(page, "document.body.innerText.includes('a.py:1')"))


@part("dashboard: back, refresh and direct links")
def dashboard(page):
    open_demo(page)
    page.go_back()
    check("Back from the dashboard leads to the page before it", soon(page, "location.pathname === '/demo'"), page.url)
    page.go_forward()
    expect(page.get_by_role("heading", name="Findings")).to_be_visible()
    for path, title in INSIDE.items():
        page.goto(SITE + path)
        page.wait_for_load_state("networkidle")
        first = page.locator("h1").inner_text()
        if title:
            check(f"{path} opens directly", first == title, first)
        page.reload()
        page.wait_for_load_state("networkidle")
        check(f"{path} survives a refresh", page.locator("h1").inner_text() == first and page.url == SITE + path)
        check(f"{path} has its own title", page.title() not in ("", "QuantumGuard", "Scan report | QuantumGuard"), page.title())
    # through the menu and all the way back
    page.goto(SITE + "/app")
    trail = ["Scans", "Inventory", "Plan", "Assets", "Alerts", "Team"]
    for name in trail:
        page.get_by_label("Dashboard").get_by_role("link", name=re.compile(f"^{name}")).click()
        page.wait_for_url(f"**/app/{name.lower()}")
    for name in reversed(trail[:-1]):
        page.go_back()
        check(f"Back through the menu to {name}", soon(page, f"location.pathname === '/app/{name.lower()}'"))
    page.go_back()
    check("Back through the menu to Overview", soon(page, "location.pathname === '/app'"))


@part("dashboard: Back keeps your place")
def keeps_place(page):
    page.goto(SITE + "/app")
    link = page.locator("section a[href^='/app/scans/']").last
    link.scroll_into_view_if_needed()
    page.wait_for_timeout(300)
    before = page.evaluate("scrollY")
    link.click()
    page.wait_for_url("**/app/scans/*")
    expect(page.get_by_role("heading", name="Findings", exact=True)).to_be_visible()
    check("a report starts at the top", soon(page, "scrollY === 0"))
    check("a report names what was scanned in its title", "sample/" in page.title(), page.title())
    check("a report has a link back to all scans", page.locator("main").get_by_role("link", name="All scans").count() == 1)
    page.go_back()
    check("Back from a report returns to the same place", before > 100 and soon(page, f"Math.abs(scrollY - {before}) < 80"), f"{before} then {page.evaluate('scrollY')}")


@part("dashboard: Back keeps filters")
def keeps_filters(page):
    page.goto(SITE + "/app/scans")
    page.get_by_label("Search targets").fill("web-shop")
    page.get_by_label("Type").select_option("github")
    check("the filter works", soon(page, "[...document.querySelectorAll('main tbody a')].length > 0 && ![...document.querySelectorAll('main tbody a')].some(a => a.innerText.includes('payments'))"))
    page.locator("main tbody a").first.click()
    page.wait_for_url("**/app/scans/*-*")
    page.go_back()
    expect(page.get_by_label("Search targets")).to_have_value("web-shop")
    expect(page.get_by_label("Type")).to_have_value("github")
    check("Back keeps the search and the type", True)
    page.reload()
    expect(page.get_by_label("Search targets")).to_have_value("web-shop")
    check("a refresh keeps the search", True)


@part("dashboard: Back and refresh keep tabs")
def keeps_tabs(page):
    page.goto(SITE + "/app/plan")
    page.get_by_role("tab", name="All").click()
    page.locator("main tbody a").first.click()
    page.wait_for_url("**/app/scans/*")
    page.go_back()
    expect(page.get_by_role("tab", name="All")).to_have_attribute("aria-selected", "true")
    check("Back keeps the plan's tab", True)
    page.goto(SITE + "/app/inventory")
    page.get_by_label("Status").select_option("replace_2030")
    page.reload()
    expect(page.get_by_label("Status")).to_have_value("replace_2030")
    check("a refresh keeps the inventory filter", True)


@part("dashboard: team tab")
def keeps_team_tab(page):
    page.goto(SITE + "/app/team")
    page.get_by_role("tab", name="Audit log").click()
    page.reload()
    expect(page.get_by_role("tab", name="Audit log")).to_have_attribute("aria-selected", "true")
    check("a refresh keeps the team tab", True)


@part("comparison")
def comparison(page):
    page.goto(SITE + "/app/scans?search=web-shop")
    page.locator("main tbody a").first.click()
    page.get_by_label("Compare with").select_option(index=1)
    expect(page.get_by_text("Fixed since then")).to_be_visible()
    page.reload()
    expect(page.get_by_text("Fixed since then")).to_be_visible()
    page.go_back()
    expect(page.get_by_role("heading", name="Findings", exact=True)).to_be_visible()
    check("a comparison can be refreshed, and Back closes it", True)


@part("report on paper")
def on_paper(page):
    page.goto(SITE + "/app/scans?search=web-shop")
    page.locator("main tbody a").first.click()
    expect(page.get_by_role("heading", name="Findings", exact=True)).to_be_visible()
    open(f"{SHOTS}/report.pdf", "wb").write(page.pdf(format="A4"))
    text = subprocess.run(["pdftotext", "-layout", f"{SHOTS}/report.pdf", "-"], capture_output=True, text=True).stdout
    check("the printed report has the target and the findings", "sample/web-shop" in text and "SHA-1" in text and "NIST SP 800-53" in text)
    check("the printed report leaves the buttons out", "Download CBOM" not in text and "New scan" not in text)


@part("screen sizes in between")
def sizes(browser):
    context = browser.new_context()
    page = context.new_page()
    open_demo(page)
    for width in (320, 360, 600, 768, 1024, 1161, 1440, 1920):
        page.set_viewport_size({"width": width, "height": 800})
        for path in ("/", "/docs", "/app/scan", *INSIDE):
            page.goto(SITE + path)
            page.wait_for_load_state("networkidle")
            wide = page.evaluate("document.documentElement.scrollWidth - innerWidth")
            check(f"{width} px {path}: nothing sticks out", wide <= 1, f"{wide} px too wide")
    context.close()


@part("unknown addresses")
def unknown(page):
    for path in ("/nothing-here", "/app/nothing-here", "/app/scans/not-a-scan", f"/app/scans/{uuid.uuid4()}"):
        page.goto(SITE + path)
        page.wait_for_load_state("networkidle")
        text = page.inner_text("body")
        check(f"{path.split('/')[-1][:12]}: says that it does not exist", "There is no page here" in text or "not found" in text.lower() or "no such" in text.lower(), text[:160].replace("\n", " "))
        check(f"{path.split('/')[-1][:12]}: offers a way on", page.locator("main a[href^='/']").count() > 0)
        check(f"{path.split('/')[-1][:12]}: does not offer to retry what cannot work", page.get_by_role("button", name="Try again").count() == 0)


@part("unknown addresses, signed out")
def unknown_out(page):
    page.goto(SITE + "/app/nothing-here")
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(500)
    check("an unknown address does not ask to sign in first", "There is no page here" in page.inner_text("body"))


@part("signing in and out")
def account(page, db):
    email = f"nav-{uuid.uuid4().hex[:8]}@example.com"
    page.goto(SITE + "/pricing")
    page.goto(SITE + "/app/plan")
    check("a private page asks to sign in", soon(page, "document.body.innerText.includes('Sign in to continue')"))
    page.get_by_role("link", name="Sign in").click()
    page.get_by_role("link", name="Create an account").click()
    expect(page.get_by_role("heading", name="Create your account")).to_be_visible()
    page.get_by_label("E-mail").fill(email)
    page.get_by_label("Password").fill("correct horse battery")
    page.get_by_role("button", name="Create account").click()
    page.wait_for_url("**/app/plan")
    for path in ("/sign-in", "/register"):
        page.goto(SITE + path)
        check(f"{path} is skipped for someone signed in", soon(page, "location.pathname === '/app'"), page.url)
    page.goto(SITE + "/")
    check("the website offers the dashboard to someone signed in", soon(page, "[...document.querySelectorAll('header a')].some(a => a.innerText === 'Open dashboard')"))
    page.get_by_role("link", name="Open dashboard").click()
    page.wait_for_url("**/app")
    page.go_back()
    check("Back from the dashboard to the website", soon(page, "location.pathname === '/'"))

    # a deleted report is not where Back leads
    scan_zip(page, "gone.zip", shop())
    page.wait_for_url(re.compile(r"/app/scans/[0-9a-f-]+$"), timeout=30000)
    gone = page.url
    page.get_by_role("button", name="Delete", exact=True).click()
    page.get_by_role("button", name="Delete scan").click()
    page.wait_for_url("**/app/scans")
    page.go_back()
    page.wait_for_timeout(500)
    check("Back does not lead to a deleted report", page.url != gone, page.url)

    # many scans: pages of the list have addresses too
    with db, db.cursor() as cur:
        cur.execute("""INSERT INTO scan_history (id, user_id, scan_type, target, score, findings, created_at)
                       SELECT gen_random_uuid()::text, id, 'github', 'old/project-' || n, 50, 1, NOW() - n * INTERVAL '1 day' FROM users, generate_series(1, 60) n WHERE email = %s""", (email,))
    page.goto(SITE + "/app/scans")
    page.get_by_role("button", name="Older").click()
    expect(page.get_by_text("26 to 50 of 60")).to_be_visible()
    page.reload()
    expect(page.get_by_text("26 to 50 of 60")).to_be_visible()
    page.go_back()
    expect(page.get_by_text("1 to 25 of 60")).to_be_visible()
    check("list pages survive a refresh, and Back turns the page", True)

    # the question "is it you?" does not stay behind on another page
    with db, db.cursor() as cur:
        cur.execute("UPDATE users SET email_verified_at = NOW() WHERE email = %s", (email,))
        cur.execute("UPDATE sessions SET auth_at = NOW() - INTERVAL '1 hour' WHERE user_id = (SELECT id FROM users WHERE email = %s)", (email,))
    page.goto(SITE + "/app/team")
    page.get_by_label("Name").fill("Nav Ltd")
    page.get_by_role("button", name="Create organization").click()
    page.get_by_role("tab", name="API keys").click()
    page.get_by_label("Name").fill("Key")
    page.get_by_role("button", name="Create key").click()
    expect(page.get_by_role("dialog")).to_be_visible()
    page.go_back()
    page.wait_for_timeout(500)
    check("Back closes the identity question", page.get_by_role("dialog").count() == 0 or page.url.endswith("tab=keys"), page.url)
    with db, db.cursor() as cur:
        cur.execute("UPDATE sessions SET auth_at = NOW() WHERE user_id = (SELECT id FROM users WHERE email = %s)", (email,))

    # profile
    page.goto(SITE + "/app/settings")
    page.get_by_label("Name").fill("Nav Tester")
    page.get_by_role("button", name="Save", exact=True).click()
    expect(page.get_by_role("button", name="Nav Tester, account menu")).to_be_visible()
    page.reload()
    expect(page.get_by_label("Name")).to_have_value("Nav Tester")
    with page.expect_download() as d:
        page.get_by_role("button", name="Download my data").click()
    check("profile is kept and data can be downloaded", email in open(d.value.path()).read())

    # the session ends while a page is open
    page.goto(SITE + "/app/scans")
    page.wait_for_load_state("networkidle")
    with db, db.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE email = %s)", (email,))
    page.get_by_label("Dashboard").get_by_role("link", name="Inventory").click()
    expect(page.get_by_text("Sign in to continue")).to_be_visible()
    page.get_by_role("link", name="Sign in").click()
    page.get_by_label("E-mail").fill(email)
    page.get_by_label("Password").fill("correct horse battery")
    page.get_by_role("button", name="Sign in", exact=True).click()
    page.wait_for_url("**/app/inventory")
    check("after an expired session you return to the page you wanted", True)
    page.go_back()
    page.wait_for_timeout(600)
    check("Back after signing in does not show the sign-in form", page.get_by_label("Password").count() == 0, page.url)

    page.goto(SITE + "/app/settings")
    page.get_by_role("button", name="account menu").click()
    page.get_by_role("button", name="Sign out", exact=True).click()
    page.wait_for_url(SITE + "/")
    page.go_back()
    page.wait_for_timeout(800)
    check("Back after signing out shows nothing private", email not in page.inner_text("body") and "Sign in to continue" in page.inner_text("body"))
    return email


@part("service unreachable")
def outage(page):
    open_demo(page)
    page.route(API + "/**", lambda r: r.abort())
    for path in ("Scans", "Inventory", "Plan", "Assets", "Alerts"):
        page.get_by_label("Dashboard").get_by_role("link", name=re.compile(f"^{path}")).click()
        expect(page.get_by_text("We could not reach the service").first).to_be_visible()
    page.unroute(API + "/**")
    page.get_by_label("Dashboard").get_by_role("link", name="Scans").click()
    page.route(API + "/scans**", lambda r: r.fulfill(status=500, body="oops", headers={"access-control-allow-origin": SITE, "access-control-allow-credentials": "true"}))
    page.reload()
    expect(page.get_by_text("The service had a problem")).to_be_visible()
    page.unroute(API + "/scans**")
    page.get_by_role("button", name="Try again").click()
    expect(page.get_by_role("link", name="sample/web-shop").first).to_be_visible()
    check("an outage is explained, and Try again works", True)


@part("a page part that does not load")
def missing_part(browser):
    """After a release, tabs opened before it ask for files that are gone."""
    context = browser.new_context(viewport={"width": 1280, "height": 860})
    page = context.new_page()
    page.goto(SITE + "/")
    page.wait_for_load_state("networkidle")
    context.route(re.compile(r"/assets/(Scan|Shell|Pages)-.*\.js"), lambda r: r.abort())
    page.locator("a[href^='/app/scan']").first.click()
    page.wait_for_timeout(2500)
    text = page.inner_text("body").strip()
    check("a missing file does not leave a blank page", len(text) > 40, repr(text[:80]))
    context.unroute(re.compile(r"/assets/(Scan|Shell|Pages)-.*\.js"))
    if page.get_by_role("button", name="Load the page again").count():
        page.get_by_role("button", name="Load the page again").click()
    else:
        page.reload()
    expect(page.get_by_role("heading", name="New scan")).to_be_visible()
    context.close()


WATCH = """() => { window.__seen = 0; window.__print = 0; window.print = () => { window.__print++; };
  new MutationObserver((l) => { window.__seen += l.length; }).observe(document.documentElement, {subtree: true, childList: true, attributes: true, characterData: true}); }"""
CONTROLS = "a[href], button, summary, select, input[type=checkbox], [role=tab], [onclick]"


@part("every control")
def every_control(page, path, scope, ready=None):
    """Press everything once. Something has to happen: a page, a download, a message, a change on the screen."""
    global clicked
    page.goto(SITE + path)
    page.wait_for_load_state("networkidle")
    here, seen = page.url, {}
    names = page.locator(f"{scope} >> {CONTROLS}").evaluate_all("els => els.map(e => [e.tagName, (e.getAttribute('aria-label') || e.innerText || e.name || '').trim().slice(0, 60), e.getAttribute('href') || '', e.disabled === true, !!(e.offsetWidth || e.offsetHeight)])")
    for i, (tag, name, href, off, shown) in enumerate(names):
        key = (tag, name if not href else re.sub(r"[0-9a-f-]{20,}", "ID", href))
        seen[key] = seen.get(key, 0) + 1
        if off or not shown or seen[key] > 1:
            continue
        label = f"{path} {scope}: {tag.lower()} \"{name}\""
        if href.startswith(("http", "mailto:")):
            check(label, bool(name))
            continue
        if page.url != here or i:
            page.goto(here)
            page.wait_for_load_state("networkidle")
        page.evaluate(WATCH)
        events = []
        page.once("download", lambda d: events.append("download"))
        asked = lambda r: events.append("request")  # noqa: E731
        page.on("request", asked)
        item = page.locator(f"{scope} >> {CONTROLS}").nth(i)
        try:
            if tag == "SELECT":
                if item.locator("option").count() < 2:
                    continue
                item.select_option(index=1)
            else:
                item.click(timeout=4000)
        except Exception as e:  # noqa: BLE001
            check(label, False, "cannot be pressed: " + str(e).splitlines()[0][:120])
            continue
        finally:
            clicked += 1
        page.wait_for_timeout(350)
        happened = events or page.url != here or href.split("?")[0] == here.replace(SITE, "").split("?")[0] or page.evaluate("window.__seen === undefined || window.__seen + window.__print > 0") or item.get_attribute("aria-selected") == "true" or item.get_attribute("aria-pressed") == "true"
        invalid = page.evaluate("!!document.querySelector('form :invalid')") and tag == "BUTTON"
        check(label, bool(happened or invalid), "" if happened or invalid else "nothing happens")
        body = page.inner_text("body").strip()
        check(f"{label}: leads to a real page", len(body) > 40 and "There is no page here" not in body, page.url)
        page.remove_listener("request", asked)


def report():
    print(f"{len(passed)} checks passed, {len(set(problems))} problems, {clicked} controls pressed")
    for problem in dict.fromkeys(problems):
        print(" -", problem)


with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROME", "/usr/bin/google-chrome"), args=["--no-sandbox"])

    def tab(width=1280, height=860):
        page = browser.new_context(viewport={"width": width, "height": height}, accept_downloads=True).new_page()
        page.set_default_timeout(12000)
        page.on("pageerror", lambda e: problems.append(f"script error at {page.url}: {str(e)[:200]}"))
        return page

    only = os.getenv("ONLY", "")
    if only.startswith("fn:"):                                         # one journey, while working on it
        globals()[only[3:]](tab(), *([psycopg2.connect(os.environ["DATABASE_URL"])] if only == "fn:account" else []))
        only = "none"
    if only in ("", "journeys"):
        public_history(tab()); tools(tab()); busy_tool(tab()); visitor_result(tab()); unknown_out(tab()); missing_part(browser); sizes(browser)  # noqa: E702
        inside = tab()
        for journey in (dashboard, keeps_place, keeps_filters, keeps_tabs, keeps_team_tab, comparison, on_paper, unknown):
            journey(inside)
        outage(tab())
        account(tab(), psycopg2.connect(os.environ["DATABASE_URL"]))
        phone = tab(390, 844)
        tools(phone)
    if only in ("", "controls"):
        page = tab()
        for path in PUBLIC:
            every_control(page, path, "main")
        every_control(page, "/platform", "header")
        every_control(page, "/platform", "footer")
        every_control(page, "/app/scan", "header")
        page = tab()
        open_demo(page)
        for path in INSIDE:
            every_control(page, path, "main")
        page.goto(SITE + "/app/scans")
        page.locator("main tbody a").first.click()
        page.wait_for_url("**/app/scans/*")
        every_control(page, page.url.replace(SITE, ""), "main")
        every_control(page, "/app/scans", "header")
    browser.close()
report()
sys.exit(bool(problems))
