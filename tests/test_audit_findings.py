"""One regression test for each finding of the December 28, 2026 audits. Each failed before its fix."""

import io
import os
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import psycopg2
import pytest
import requests

import api
from core import mailer
from core.archive import safe_extract
from core.migrations import LOCKED_HASH
from scanner.dependency_scanner import scan_dependencies
from scanner.scan import check_crypto_agility, scan_directory
from services import assets
from services.store import MAX_SAVED, code_report, compare
from tests.conftest import TEST_DB, needs_db
from tests.test_platform import code_for, outbox, repo, scan, token_from, two_step  # noqa: F401  (fixtures)

RSA = "key = RSA.generate(2048)\n"


# ── 1. Address confirmation is always required ───────────────

@needs_db
def test_unconfirmed_address_cannot_share_data_even_without_email(person, monkeypatch):
    monkeypatch.setattr(mailer, "transport", lambda: None)
    owner, stranger = person("owner"), person("victim", verified=False)
    assert owner.call("POST", "/org/create", json={"name": "Acme"}).status_code == 200
    invite = owner.call("POST", "/org/invite", json={"email": stranger.email, "role": "admin"}).json()["invitation_id"]
    assert stranger.call("GET", "/org/invitations").json() == {"invitations": []}          # not even who invited them
    for answer in ("accept", "decline"):
        r = stranger.call("POST", f"/org/invitations/{invite}/{answer}")
        assert r.status_code == 403 and "Google" in r.json()["detail"]
    assert stranger.call("POST", "/org/create", json={"name": "Mine"}).status_code == 403
    assert stranger.call("GET", "/org/me").status_code == 404


@needs_db
def test_confirmation_link_works_only_for_the_account_that_is_signed_in(client, person, outbox):  # noqa: F811
    squatter, owner = person("victim", verified=False), person("other", verified=False)
    token = token_from(next(m for m in outbox if m[0] == squatter.email))
    assert client.post("/auth/verify-email", json={"token": token}).status_code == 401      # the real owner just presses the link
    assert owner.call("POST", "/auth/verify-email", json={"token": token}).status_code == 403
    assert squatter.call("GET", "/auth/me").json()["email_verified"] is False
    assert squatter.call("POST", "/auth/verify-email", json={"token": token}).status_code == 200      # a refusal does not use it up


@needs_db
def test_reset_by_the_real_owner_removes_a_squatters_second_step(client, two_step, outbox):  # noqa: F811
    with api.db_cursor() as cur:
        cur.execute("UPDATE users SET email_verified_at = NULL WHERE id = %s", (two_step.id,))
    client.post("/auth/forgot-password", json={"email": two_step.email})
    client.post("/auth/reset-password", json={"token": token_from(outbox[-1]), "password": "the real owner here"})
    assert "access_token" in client.post("/auth/login", json={"email": two_step.email, "password": "the real owner here"}).json()


# ── 2. Leaving an organization ends access to its scans ──────

@needs_db
@pytest.mark.parametrize("how", ["removed", "left"])
def test_former_member_loses_organization_scans(org, repo, how):  # noqa: F811
    member, owner = org["member"], org["owner"]
    scan_id, second = scan(member), scan(member)
    assert member.call("GET", f"/scans/{scan_id}").status_code == 200
    by = owner if how == "removed" else member
    assert by.call("DELETE", f"/org/member/{member.email}").status_code == 200
    for method, path in (("GET", f"/scans/{scan_id}"), ("GET", f"/scans/{scan_id}/cbom"), ("GET", f"/scans/{second}/compare/{scan_id}"),
                         ("DELETE", f"/scans/{scan_id}"), ("POST", f"/plan/from-scan/{scan_id}")):
        assert member.call(method, path).status_code == 404, path
    assert member.call("GET", "/scans").json()["total"] == 0
    assert member.call("GET", "/auth/history").json()["total"] == 0
    assert member.call("GET", "/auth/export").json()["scans"] == []
    assert member.call("GET", "/overview").json()["repositories"] == [] and member.call("GET", "/inventory").json()["targets"] == 0
    assert owner.call("GET", f"/scans/{scan_id}").status_code == 200
    mine = scan(member)                                                                    # private scans still work
    assert member.call("GET", f"/scans/{mine}").status_code == 200 and owner.call("GET", f"/scans/{mine}").status_code == 404


@needs_db
def test_deleting_an_account_keeps_the_organizations_records(org, repo):  # noqa: F811
    member, owner = org["member"], org["owner"]
    shared = scan(member)
    owner.call("DELETE", f"/org/member/{member.email}")
    private = scan(member)
    assert member.call("POST", "/auth/delete-account", json={"password": member.password, "confirm": member.email}).status_code == 200
    kept = owner.call("GET", f"/scans/{shared}")
    assert kept.status_code == 200 and member.email not in kept.text
    with api.db_cursor() as cur:
        cur.execute("SELECT COUNT(*) AS n FROM scan_history WHERE id = %s", (private,))
        assert cur.fetchone()["n"] == 0


@needs_db
@pytest.mark.parametrize("how", ["removed", "demoted"])
def test_keys_die_with_the_right_to_manage_them(client, org, repo, how):  # noqa: F811
    admin, owner = org["admin"], org["owner"]
    key, keep = (p.call("POST", "/org/api-keys", json={"name": "ci"}).json()["api_key"] for p in (admin, owner))
    use = lambda k: client.post("/scan-github", json={"github_url": "https://github.com/acme/shop"}, headers={"X-API-Key": k}).status_code  # noqa: E731
    assert use(key) == 200
    r = owner.call("DELETE", f"/org/member/{admin.email}") if how == "removed" else owner.call("PATCH", f"/org/member/{admin.email}", json={"role": "member"})
    assert "revoked: 1" in r.json()["message"]
    assert use(key) == 401 and use(keep) == 200


# ── 3. Going back to version 3 does not open two-step accounts ──

@needs_db
def test_the_column_version_3_reads_never_matches_while_two_step_is_on(client, two_step):  # noqa: F811
    def stored():
        with api.db_cursor() as cur:
            cur.execute("SELECT hashed_password, mfa_password_hash FROM users WHERE id = %s", (two_step.id,))
            return cur.fetchone()
    assert stored()["hashed_password"] == LOCKED_HASH and not api.verify_password(two_step.password, LOCKED_HASH)
    r = two_step.call("POST", "/auth/change-password", json={"current_password": two_step.password, "new_password": "changed while it is on"})
    two_step.token = r.json()["access_token"]
    assert stored()["hashed_password"] == LOCKED_HASH                                       # also after a change
    assert client.post("/auth/login", json={"email": two_step.email, "password": "changed while it is on"}).json()["mfa_required"]
    with pytest.raises(psycopg2.errors.CheckViolation), api.db_cursor() as cur:               # and the database insists
        cur.execute("UPDATE users SET hashed_password = mfa_password_hash WHERE id = %s", (two_step.id,))
    assert two_step.call("POST", "/auth/mfa/disable", json={"code": code_for(two_step.secret, 1), "password": "changed while it is on"}).status_code == 200
    assert "access_token" in client.post("/auth/login", json={"email": two_step.email, "password": "changed while it is on"}).json()


@needs_db
def test_real_version_3_refuses_a_two_step_account(client, person, two_step, tmp_path):  # noqa: F811
    root = Path(__file__).parent.parent
    old = subprocess.run(["git", "archive", "--format=tar", "92d36ce"], cwd=root, capture_output=True)
    if old.returncode:
        assert not os.getenv("CI"), "CI must fetch the full history for this test"
        pytest.skip("version 3 is not in this copy of the repository")
    subprocess.run(["tar", "x", "-C", str(tmp_path)], input=old.stdout, check=True)
    plain = person("plain")
    env = {**os.environ, "DATABASE_URL": TEST_DB, "CORS_ORIGINS": "http://localhost"}
    server = subprocess.Popen([sys.executable, "-m", "uvicorn", "api:app", "--port", "8079"], cwd=tmp_path, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                assert requests.get("http://127.0.0.1:8079/health", timeout=2).json()["version"] == "3.0.0"
                break
            except requests.ConnectionError:
                time.sleep(0.5)
        login = lambda who, pw: requests.post("http://127.0.0.1:8079/auth/login", json={"email": who.email, "password": pw}, timeout=10).status_code  # noqa: E731
        assert login(plain, plain.password) == 200          # version 3 itself works on this database
        assert login(two_step, two_step.password) == 401    # and never skips the second step
        assert login(two_step, "") in (401, 422)
    finally:
        server.terminate()
        server.wait(10)


# ── 4. Nothing is left out silently ──────────────────────────

def tree(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return str(tmp_path)


def test_oversized_and_long_line_files_are_reported(tmp_path):
    stats = {}
    root = tree(tmp_path, {"small.py": "x = 1\n", "big.py": RSA + "#" * 100 + "\n" * (1024 * 1024), "wide.js": "a = 1;" + " " * 60_000 + "crypto.createHash('md5')\n",
                           "vendor/lib.py": RSA, "notes.txt": "x" * 2_000_000})
    assert scan_directory(root, stats) == []
    assert stats["complete"] is False and stats["skipped_count"] == 2 and stats["folders_skipped"] == ["vendor"]
    assert {s["file"] for s in stats["skipped"]} == {"big.py", "wide.js"}


@pytest.mark.parametrize("name,use,vuln", [("a.js", "crypto.createHash('md5')", "MD5"), ("a.py", "RSA.generate(2048)", "RSA"), ("A.java", 'MessageDigest.getInstance("MD5")', "MD5")])
def test_uses_in_long_lines_are_found_wherever_the_line_is_cut(tmp_path, name, use, vuln):
    for before in range(300, 900, 37):
        stats = {}
        found = scan_directory(tree(tmp_path, {name: "x = 1; " + "y = 2; " * (before // 7) + " " * (before % 7) + f"k = {use}; " + "z = 3; " * 100 + "\n"}), stats)
        assert [f["vulnerability"] for f in found if f["vulnerability"] == vuln] == [vuln] and stats["complete"], before


def test_long_lines_do_not_slow_the_scan(tmp_path):
    start = time.monotonic()
    scan_directory(tree(tmp_path, {"a.js": ("crypto(" * 7000 + "\n") * 20, "b.py": ("'" * 49_000 + "\n") * 20}), {})
    assert time.monotonic() - start < 20


def test_unreadable_file_is_reported_and_does_not_stop_the_scan(tmp_path, monkeypatch):
    import scanner.scan as engine
    real = engine.scan_file
    monkeypatch.setattr(engine, "scan_file", lambda p, rel, *rest: (_ for _ in ()).throw(ValueError("x")) if rel == "bad.py" else real(p, rel, *rest))
    stats = {}
    found = scan_directory(tree(tmp_path, {"bad.py": RSA, "good.py": RSA}), stats)
    assert {f["file"] for f in found} == {"good.py"} and stats["skipped"][0]["file"] == "bad.py" and not stats["complete"]


def test_huge_file_in_a_zip_is_reported(tmp_path, monkeypatch):
    monkeypatch.setattr("core.archive.MAX_MEMBER_BYTES", 3 * 1024 * 1024)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("huge.py", RSA + "\n" * (4 * 1024 * 1024))
    with zipfile.ZipFile(buffer) as z:
        safe_extract(z, str(tmp_path))
    stats = {}
    scan_directory(str(tmp_path), stats)
    assert stats["skipped"][0]["file"] == "huge.py" and not stats["complete"]


def test_partial_scan_says_so_in_the_answer_the_cbom_and_the_badge(client, monkeypatch):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("app-main/a.py", "x = 1\n"), z.writestr("app-main/big.py", RSA + "\n" * (1024 * 1024))
    send = lambda path: client.post(path, files={"file": ("a.zip", buffer.getvalue(), "application/zip")}).json()  # noqa: E731
    r = send("/public-scan-zip")
    assert r["coverage"]["complete"] is False and "not read" in r["warning"]
    assert r["scan_summary"]["files_scanned"] == 1 and r["scan_summary"]["truncated"]        # used to say 2 and False
    props = {p["name"]: p["value"] for p in send("/export-cbom-zip")["metadata"]["properties"]}
    assert props["quantumguard:complete"] == "no" and props["quantumguard:files-not-read"] == "1"
    monkeypatch.setattr(api, "_download_github_zip", lambda url, token=None: (buffer.getvalue(), "acme", "app"))
    badge = client.get("/badge/acme/app").text
    assert "partial scan" in badge and "low risk" not in badge


def test_broken_manifest_is_not_counted_as_clean(tmp_path):
    r = scan_dependencies(tree(tmp_path, {"package.json": "{ not json", "requirements.txt": "#" * (1024 * 1024 + 1)}))
    assert {m["file"] for m in r["manifests_not_read"]} >= {"requirements.txt"} and r["total_manifests_scanned"] + len(r["manifests_not_read"]) == 2


def test_agility_check_is_bounded_and_reports_what_it_left_out(tmp_path):
    r = check_crypto_agility(tree(tmp_path, {"big.py": "k = 'a'\n" * 200_000, "ok.py": "iv = b'0000000000'\n"}))
    assert r["coverage"]["complete"] is False and r["coverage"]["skipped"][0]["file"] == "big.py" and r["hardcoded_count"] == 1


# ── 5. Comparisons stay true for large and partial scans ─────

COMPLETE = {"complete": True, "skipped": [], "skipped_count": 0, "timed_out": False, "file_limit_reached": False}


def finding(i, **more):
    return {"file": f"f{i}.py", "line": 1, "vulnerability": "MD5", "severity": "MEDIUM", "confidence": "HIGH", "code": f"md5({i})", **more}


def report(findings, **cover):
    return code_report({"findings": findings, "scan_summary": {}, "coverage": {**COMPLETE, **cover}})


def test_more_than_2000_findings_compare_exactly():
    many = [finding(i) for i in range(5000)]
    d = compare(report(many), report([finding(-1), *many[:-1]]))
    assert ([f["file"] for f in d["added"]], [f["file"] for f in d["fixed"]], d["unchanged"], d["not_compared"], d["complete"]) == (["f-1.py"], ["f4999.py"], 4999, [], True)


def test_above_the_storage_limit_nothing_is_guessed(monkeypatch):
    monkeypatch.setattr("services.store.MAX_SAVED", 10)
    serious = finding(99, severity="CRITICAL")
    old, new = report([finding(i) for i in range(5)]), report([finding(i) for i in range(20, 40)] + [serious])
    assert new["findings_truncated"] and new["findings_total"] == 21 and new["findings"][0]["file"] == "f99.py"
    d = compare(old, new)
    assert d["fixed"] == [] and len(d["not_compared"]) == 5 and d["complete"] is False
    assert MAX_SAVED >= 20_000


@pytest.mark.parametrize("cover", [{"complete": False, "skipped": [{"file": "f1.py", "reason": "large"}], "skipped_count": 1}, {"complete": False, "timed_out": True}, {"complete": False, "file_limit_reached": True}])
def test_a_file_that_was_not_read_is_not_fixed(cover):
    d = compare(report([finding(1)]), report([], **cover))
    assert d["fixed"] == [] and [f["in"] for f in d["not_compared"]] == ["old"]
    back = compare(report([], **cover), report([finding(1)]))
    assert back["added"] == [] and [f["in"] for f in back["not_compared"]] == ["new"]


def test_monitoring_tells_when_a_check_was_not_complete():
    alerts = assets._alerts({"target": "acme/app"}, report([]), report([], complete=False, skipped=[{"file": "a.py", "reason": "large"}], skipped_count=1))
    assert [a[0] for a in alerts] == ["coverage"]


@needs_db
def test_plan_does_not_claim_success_from_a_partial_scan(org, repo):  # noqa: F811
    owner = org["owner"]
    owner.call("POST", f"/plan/from-scan/{scan(owner)}")
    repo.clear()
    repo["a.py"] = RSA + "\n" * (1024 * 1024)
    scan(owner)
    tasks = owner.call("GET", "/plan").json()["tasks"]
    assert tasks and all(t["uses_left"] == 0 and t["uses_complete"] is False for t in tasks)
    assert owner.call("GET", "/inventory").json()["incomplete"] == ["acme/shop"]


# ── Found by us while checking the list above ────────────────

@needs_db
def test_old_scans_are_deleted_without_an_outside_timer(person, repo, monkeypatch):  # noqa: F811
    user = person()
    scan_id = scan(user)
    with api.db_cursor() as cur:
        cur.execute("UPDATE scan_history SET created_at = NOW() - INTERVAL '400 days' WHERE id = %s", (scan_id,))
    turns = iter([False, True])
    monkeypatch.setattr(assets._stop, "wait", lambda seconds: next(turns))
    assets._loop()
    assert user.call("GET", f"/scans/{scan_id}").status_code == 404


@needs_db
def test_the_pool_does_not_run_dry(client):
    """Our own bookkeeping once overwrote the library's, and connections were never given back."""
    import concurrent.futures

    def work(_):
        with api.db_cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            return cur.fetchone()["ok"]
    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        for idle in (False, True):
            if idle:
                api.db_pool._last_used = {k: 0.0 for k in api.db_pool._last_used}
            assert list(pool.map(work, range(300))) == [1] * 300
    assert len(api.db_pool._used) == 0 and len(api.db_pool._last_used) <= 10
