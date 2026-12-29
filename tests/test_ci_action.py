"""action.yml, run as GitHub would run it: a real repository, a real server, a real API key."""

import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import uvicorn
import yaml

import api
from services.store import QUANTUM
from tests.conftest import needs_db

ROOT = Path(__file__).parent.parent
MD5 = "import hashlib\nhashlib.md5(b'x')\n"
RSA = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


@pytest.fixture(scope="module")
def url(client):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(api.app, port=port, log_level="error", lifespan="off"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True


@pytest.fixture
def repo(tmp_path):
    def make(**files):
        git = lambda *a: subprocess.run(["git", "-C", tmp_path, *a], check=True, capture_output=True)  # noqa: E731
        git("init", "-q")
        for name, text in files.items():
            (tmp_path / name.replace("__", ".")).write_text(text)
        git("add", "-A")
        (tmp_path / "secret.py").write_text(MD5)              # not tracked, so it must not be sent
        return tmp_path
    return make


def run(url, repo, out, **settings):
    step = yaml.safe_load((ROOT / "action.yml").read_text())["runs"]["steps"][0]["run"]
    env = {"PATH": f"{Path(sys.executable).parent}:{os.environ['PATH']}", "GITHUB_ACTION_PATH": str(ROOT), "GITHUB_REPOSITORY": "acme/billing", "GITHUB_STEP_SUMMARY": f"{out}/summary", "GITHUB_OUTPUT": f"{out}/output",
           "QG_API_URL": url, "QG_PATH": str(repo), "QG_FAIL_ON": "weak", "QG_WAIT": "0", **settings}
    r = subprocess.run(["bash", "-c", step], env=env, capture_output=True, text=True, timeout=90)
    return r.returncode, r.stdout + r.stderr


@needs_db
def test_it_marks_lines_fails_and_saves_for_the_organization(url, org, repo, tmp_path_factory):
    out, folder = tmp_path_factory.mktemp("out"), repo(a__py=MD5, b__py=RSA)
    key = org["owner"].call("POST", "/org/api-keys", json={"name": "CI"}).json()["api_key"]
    code, text = run(url, folder, out, QG_API_KEY=key)
    assert code == 1 and "::error file=a.py,line=2,title=QuantumGuard::MD5 is weak today" in text and "::warning file=b.py,line=2" in text
    assert "secret.py" not in text and key not in text
    assert "weak=1" in (out / "output").read_text() and "| `a.py:2` | MD5 | Now |" in (out / "summary").read_text()
    assert [s["target"] for s in org["viewer"].call("GET", "/scans").json()["scans"]] == ["billing.zip"]


def test_when_it_fails(url, repo, tmp_path_factory):
    out, folder = tmp_path_factory.mktemp("out"), repo(b__py=RSA)
    assert run(url, folder, out)[0] == 0 and run(url, folder, out, QG_FAIL_ON="quantum")[0] == 1 and run(url, folder, out, QG_FAIL_ON="never")[0] == 0
    code, text = run(url, folder, out, QG_FAIL_ON="sometimes")
    assert code == 1 and "fail-on must be" in text
    code, text = run(url, folder, out, QG_API_KEY="qg_wrong")
    assert code == 1 and "answered 401" in text                   # a wrong key must not pass quietly
    code, text = run("http://127.0.0.1:9", folder, out)
    assert code == 1 and "cannot be reached" in text


def test_file_names_cannot_give_orders():
    sys.path.insert(0, str(ROOT / "ops"))
    import ci_scan
    assert ci_scan.clean("a\n::set-output name=x::1,line=9") == "a%0A%3A%3Aset-output name=x%3A%3A1%2Cline=9"
    assert ci_scan.cell("a|b`\n") == "a\\|b'" and ci_scan.QUANTUM == QUANTUM
