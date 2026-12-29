"""Moving to another domain: every step of ops/domain_plan.py is given to the real service and the real site settings."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "ops"))
from domain_plan import OLD, plan, registered, show  # noqa: E402

LOOK = """
import json, api
from core import brand, mailer
from services import sso
from fastapi.testclient import TestClient
c, out = TestClient(api.app), {}
for site in ("https://quantumguard.site", "https://quantumguard.new.example", "https://evil.example"):
    out[site] = c.options("/auth/me", headers={"Origin": site, "Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "x-qg-client"}).headers.get("access-control-allow-origin")
print("LOOK" + json.dumps({"cors": out, "site": brand.SITE, "support": brand.SUPPORT, "callbacks": brand.API_URLS, "mail": mailer.render("t", ["x"])}))
"""


def service(**settings) -> dict:
    env = {"PATH": os.environ["PATH"], "HOME": "/tmp", "ENVIRONMENT": "development", "JWT_SECRET_KEY": "x" * 48, **settings}
    run = subprocess.run([sys.executable, "-c", LOOK], cwd=ROOT, env=env, capture_output=True, text=True, timeout=120)
    assert "LOOK" in run.stdout, run.stderr[-800:]
    return json.loads(run.stdout.split("LOOK")[1])


def site(**settings) -> dict:
    code = "Promise.all([import('./site.config.mjs'), import('./vercel.mjs')]).then(([a, b]) => console.log(JSON.stringify({...a.siteConfig(process.env), redirects: b.config.redirects})))"
    return json.loads(subprocess.run(["node", "-e", code], cwd=ROOT / "dashboard", env={"PATH": os.environ["PATH"], **settings}, capture_output=True, text=True, check=True).stdout)


@pytest.mark.parametrize("step", ["both", "switch", "retire"])
def test_each_step_works_for_the_service_and_the_site(step):
    p = plan("new.example", step)
    api, web = service(**p["render"]), site(**p["vercel"])
    assert api["cors"] == {"https://quantumguard.site": "https://quantumguard.site", "https://quantumguard.new.example": "https://quantumguard.new.example", "https://evil.example": None}
    assert set(api["callbacks"]) == set(p["callbacks"][i].removesuffix("/auth/sso/callback") for i in (0, 1))
    main, domain = ("https://quantumguard.site", "quantumguard.site") if step == "both" else ("https://quantumguard.new.example", "new.example")
    assert api["site"] == web["site"] == main and api["support"] == web["mail"]["support"] == f"support@{domain}"
    away = [r for r in web["redirects"] if r.get("has")]
    assert len(away) == (2 if step == "retire" else 0) and all(r["destination"].startswith(main) and not r["permanent"] for r in away)


def test_brand_and_company_can_change():
    text = service(BRAND_NAME="Other Brand", COMPANY_NAME="Other LLC", COMPANY_PLACE="Paris")["mail"]
    assert "Other LLC" in text and "Paris" in text and "Mangsri" not in text


def test_the_tool_refuses_what_cannot_work():
    for bad in ({"domain": "not a domain"}, {"domain": "new.example", "api": "api.other.example"}, {"domain": "new.example", "step": "later"}, {"domain": "new.example;rm"}):
        with pytest.raises(ValueError):
            plan(**bad)
    assert registered("api.firm.co.in") == "firm.co.in" and registered("api.firm.com") == "firm.com"
    text = show(plan("new.example"))
    assert "https://api.new.example/auth/sso/callback" in text and not re.search(r"(?i)password=|secret=|token=", text)


def test_addresses_are_written_in_one_place_only():
    """A new domain must not need a search through the code."""
    allowed = {"core/brand.py", "dashboard/site.config.mjs", "ops/domain_plan.py", "ops/check_deployment.py"}
    found = {str(f.relative_to(ROOT)) for folder in ("core", "services", "scanner", "ops", "dashboard/src", "dashboard/public") for f in (ROOT / folder).rglob("*") if f.suffix in (".py", ".js", ".jsx", ".mjs", ".html", ".txt", ".svg", ".css") and "quantumguard.site" in f.read_text()}
    found |= {f for f in ("api.py", "main.py", "dashboard/index.html", "dashboard/prerender.mjs", "dashboard/vercel.mjs") if OLD["site"] in (ROOT / f).read_text()}
    assert found <= allowed, found - allowed
