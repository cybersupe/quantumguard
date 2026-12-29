"""Use the built site as a customer would: Back, Forward, Refresh, direct addresses and a real scan.

    (cd dashboard && REACT_APP_API_URL=http://127.0.0.1:8098 npm run build)
    CORS_ORIGINS=http://127.0.0.1:3998 uvicorn main:app --port 8098 &
    python tests/e2e/navigation.py
"""
import functools
import http.server
import io
import os
import shutil
import sys
import threading
import zipfile

from playwright.sync_api import sync_playwright

BUILD = os.path.join(os.path.dirname(__file__), "..", "..", "dashboard", "build")
SITE = "http://127.0.0.1:3998"
TOOLS = {"scan": "Scanner", "agility": "Agility Checker", "tls": "TLS Analyzer", "unified": "Unified Risk", "history": "Scan History",
         "org": "Organization", "migration": "Migration", "dashboard": "Analytics", "docs": "Docs", "team": "Our Team", "billing": "Billing"}
passed, failed = 0, []


class Files(http.server.SimpleHTTPRequestHandler):
    """Like the real host: a file if there is one, otherwise the application."""

    def send_head(self):
        if not os.path.isfile(self.translate_path(self.path)):
            self.path = "/index.html"
        return super().send_head()

    def log_message(self, *args):
        pass


def check(name, ok):
    global passed
    if ok:
        passed += 1
    else:
        failed.append(name)
        print("PROBLEM", name)


def at(page, path):
    page.wait_for_timeout(120)
    return page.evaluate("location.pathname + location.search") == path


def home(page):
    return page.get_by_role("button", name="Scan Your Code Now").count() > 0


def title(page, name):
    return page.title() == f"{name} | QuantumGuard"


def main():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 3998), functools.partial(Files, directory=BUILD))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=shutil.which("google-chrome"))
        for width in (390, 768, 1440):
            page = browser.new_page(viewport={"width": width, "height": 900})
            crashes = []
            page.on("pageerror", lambda e: crashes.append(str(e)))

            def menu(label):
                if page.locator(".hamburger").is_visible() and not page.locator(".sidebar.open").count():
                    page.locator(".hamburger").click()
                page.locator(".sidebar nav").get_by_role("button", name=label).click()

            page.goto(SITE)
            page.get_by_role("button", name="Scan Your Code Now").first.click()
            check(f"{width} home opens the scanner at its own address", at(page, "/scan"))
            for name, label in TOOLS.items():
                menu(label)
                check(f"{width} {name} has an address", at(page, f"/{name}"))
            for name in list(TOOLS)[-2::-1]:
                page.go_back()
                check(f"{width} Back returns to {name}", at(page, f"/{name}"))
            page.go_back()
            check(f"{width} Back from the first tool returns home", at(page, "/") and home(page))
            page.go_forward()
            check(f"{width} Forward opens the scanner again", at(page, "/scan") and title(page, "Threat Scanner"))
            menu("Home")
            check(f"{width} the Home item goes home", at(page, "/") and home(page))
            for name in TOOLS:
                page.goto(f"{SITE}/{name}")
                first = page.title()
                page.reload()
                check(f"{width} {name} opens directly and after Refresh", at(page, f"/{name}") and page.title() == first and not home(page))
            page.locator(".main-content").get_by_role("button", name="QuantumGuard", exact=True).click()
            check(f"{width} the name at the top goes home", at(page, "/") and home(page))
            page.goto(f"{SITE}/no-such-page")
            check(f"{width} an unknown address says so", page.get_by_role("heading", name="There is no page here").is_visible())
            page.get_by_role("button", name="Go to the home page").click()
            check(f"{width} and leads home", at(page, "/") and home(page))
            check(f"{width} no page crashed {crashes}", not crashes)
            page.close()

        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(SITE)
        for name in ("privacy", "terms", "security", "disclaimer", "nist"):
            page.goto(f"{SITE}/{name}")
            check(f"{name} opens directly", not home(page) and not page.get_by_text("There is no page here").count())
        page.goto(SITE)
        page.get_by_role("button", name="Try Demo").first.click()
        example = lambda: at(page, "/scan?demo") and page.get_by_text("Scroll down to explore").count() == 1  # noqa: E731
        check("the example opens", example())
        page.go_back(), page.go_forward()
        check("and opens again after Back and Forward", example())
        page.locator(".sidebar nav").get_by_role("button", name="Home").click()
        page.get_by_role("button", name="Try Demo").first.click()
        check("and a second time in one visit", example())
        page.locator(".sidebar nav").get_by_role("button", name="Scanner").click()
        check("the scanner itself does not keep the example", at(page, "/scan") and page.get_by_text("Scroll down to explore").count() == 0)

        page.goto(f"{SITE}/dashboard")
        text = page.locator("body").inner_text()
        check("Analytics shows no invented counts", "38 findings" not in text and "all QuantumGuard users" not in text)
        check("no fixed claim that the service is online", "API Online" not in text)

        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as z:
            z.writestr("app/keys.py", "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        page.goto(f"{SITE}/scan")
        page.route("**/public-scan-zip", lambda route: (page.wait_for_timeout(1500), route.continue_()))
        page.get_by_role("button", name="Upload ZIP").click()
        page.locator("input[type=file]").set_input_files({"name": "sample.zip", "mimeType": "application/zip", "buffer": data.getvalue()})
        page.get_by_role("button", name="Run Scan").click()
        during = page.locator(".main-content").inner_text()
        check("during a scan nothing is reported before it is found", "keypair.js" not in during and "47 " not in during)
        page.get_by_text("keys.py").first.wait_for(timeout=60000)
        check("the result names the scanned file", True)

        # Words beside a score must never say more than was found
        claims = ("Quantum Safe", "COMPLIANT", "PQC-READY", "Modern Cryptography Posture", "strong post-quantum readiness")
        clean = {"quantum_readiness_score": 100, "total_findings": 0, "findings": [], "warning": "33 file(s) were excluded.", "scan_summary": {"files_scanned": 3}}
        page.unroute("**/public-scan-zip")
        page.route("**/public-scan-zip", lambda route: route.fulfill(json=clean))
        page.get_by_role("button", name="Run Scan").click()
        page.get_by_text("No known risks matched in the files read").first.wait_for()
        check("a clean, partial scan makes no claim", not any(c in page.locator("body").inner_text() for c in claims))
        for button in ("PDF Report", "NIST Report"):
            with page.expect_popup() as popup:
                page.get_by_role("button", name=button).click()
            text = popup.value.locator("body").inner_text()
            check(f"{button} makes no claim and says so", "not proof" in text and "excluded" in text and not any(c in text for c in claims))
            popup.value.close()
        page.goto(f"{SITE}/tls")
        page.route("**/analyze-tls", lambda route: route.fulfill(json={
            "domain": "example.com", "tls_version": "TLSv1.3", "cipher_suite": "TLS_AES_128_GCM_SHA256", "cipher_bits": 128, "quantum_safe": True, "tls_score": 75,
            "grade": "A+", "grade_description": "Excellent", "pqc_key_exchange_status": "supported", "pqc_group": "X25519MLKEM768", "issues": [],
            "certificate": {"public_key": "ECDSA secp256r1", "quantum_vulnerable": True, "cert_expires": "Jan 28 2027"}}))
        page.get_by_placeholder("google.com or https://github.com").fill("example.com")
        page.get_by_role("button", name="Analyze TLS").click()
        page.get_by_text("Post-quantum key exchange offered").wait_for()
        text = page.locator(".main-content").inner_text()
        check("the TLS labels agree with each other", "75/100" not in text and "Upgrade Needed" not in text and "ALIGNED" not in text and "ECDSA secp256r1" in text)
        if len(sys.argv) > 1:
            page.screenshot(path=sys.argv[1], full_page=True)
        browser.close()
    print(f"{passed} checks passed, {len(failed)} problems")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
