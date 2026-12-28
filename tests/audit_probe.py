"""The weaknesses QG-06 to QG-10, tried the same way on any version of the code. Uses only what both versions have.

    TEST_DATABASE_URL=postgresql://postgres@localhost/empty_db python tests/audit_probe.py [folder with the code]
WEAK means the weakness is there. Compare with `git worktree add /tmp/old 7b25aca`.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

CODE = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parent.parent).resolve()
os.chdir(CODE)
sys.path.insert(0, str(CODE))
os.environ.update(DATABASE_URL=os.environ["TEST_DATABASE_URL"], JWT_SECRET_KEY="k" * 40, ENVIRONMENT="test", MONITOR_IN_PROCESS="false")
import api  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

results = []


def probe(finding, weakness):
    def run(fn):
        try:
            weak = fn()
        except Exception as exc:
            weak = f"probe failed: {type(exc).__name__} {exc}"
        results.append((finding, weakness, "WEAK" if weak is True else "ok" if weak is False else weak))
        api.limiter.reset()
    return run


def found(files):
    from scanner.scan import scan_directory
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            Path(folder, name).write_text(text)
        return {f["vulnerability"] for f in scan_directory(folder) if f["confidence"] != "LOW"}


def person(client):
    p = {"email": f"{uuid.uuid4().hex}@example.com", "password": "correct horse battery"}
    body = client.post("/auth/register", json=p).json()
    with api.db_cursor() as cur:
        cur.execute("UPDATE users SET email_verified_at = NOW() WHERE id = %s", (body["user"]["id"],))
    return {**p, "id": body["user"]["id"], "head": {"Authorization": f"Bearer {body['access_token']}"}}


class Google:
    @staticmethod
    def verify_id_token(token, check_revoked=False):
        return {"uid": "g", "email": token, "email_verified": True, "name": "G", "auth_time": time.time(), "firebase": {"sign_in_provider": "google.com", "identities": {"google.com": ["g" + token]}}}


with TestClient(api.app, raise_server_exceptions=False) as client:
    @probe("QG-06", "Java RSA named through a constant and a wrapper is missed")
    def _():
        return "RSA" not in found({"A.java": 'class A { static final String N = "R" + "SA"; Cipher open(String x) throws Exception { return Cipher.getInstance(x); } void go() throws Exception { open(N); } }'})

    @probe("QG-06", "An aliased Python call with a computed name is missed")
    def _():
        return "MD5" not in found({"a.py": "import hashlib as h\nn = 'm' + 'd5'\ngetattr(h, n)(b'')\n"})

    @probe("QG-07", "A bare HelloRetryRequest earns A+ and a quantum-safe answer")
    def _():
        import threading
        from scanner import tls_analyzer as t
        listener = socket.create_server(("127.0.0.1", 0))
        ext = b"\x00\x2b\x00\x02\x03\x04\x00\x33\x00\x02\x11\xec"
        body = b"\x03\x03" + t._HRR_RANDOM + b"\x00\x13\x01\x00" + len(ext).to_bytes(2, "big") + ext
        message = b"\x02" + len(body).to_bytes(3, "big") + body

        def serve():
            conn, _ = listener.accept()
            conn.recv(4096), conn.sendall(b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message), conn.close()
        threading.Thread(target=serve, daemon=True).start()
        status, _group = t.probe_pqc_group(socket.create_connection(listener.getsockname()), "example.com")
        return t.grade_tls(95, status, "TLSv1.3", [])[0] == "A+"

    @probe("QG-08", "The browser is given a token that page scripts can read")
    def _():
        p = person(client)
        return "access_token" in client.post("/auth/login", json={k: p[k] for k in ("email", "password")}, headers={"X-QG-Client": "web"}).text

    @probe("QG-08", "A session can be renewed for ever without signing in again")
    def _():
        return client.post("/auth/refresh", headers=person(client)["head"]).status_code == 200

    @probe("QG-08", "Google opens an account that has a password, by address alone")
    def _():
        p, api.fb_auth, api._firebase_auth = person(client), Google, True
        return "access_token" in client.post("/auth/google", json={"id_token": p["email"]}).json()

    @probe("QG-08", "Two-step sign-in can be turned off without the password")
    def _():
        from core import totp
        p, step = person(client), int(time.time()) // 30
        secret = client.post("/auth/mfa/setup", json={"password": p["password"]}, headers=p["head"]).json()["secret"]
        session = client.post("/auth/mfa/enable", json={"code": totp.code_at(secret, step - 1)}, headers=p["head"]).json()["session"]
        return client.post("/auth/mfa/disable", json={"code": totp.code_at(secret, step)}, headers={"Authorization": f"Bearer {session['access_token']}"}).status_code == 200

    @probe("QG-08", "Changing the signing key at once locks every two-step account")
    def _():
        from core import totp
        sealed = totp.seal("ABC")
        os.environ.update(JWT_SECRET_KEY="n" * 40, JWT_SECRET_KEY_PREVIOUS="k" * 40)
        try:
            return totp.unseal(sealed) != "ABC"
        except Exception:
            return True
        finally:
            os.environ["JWT_SECRET_KEY"] = "k" * 40
            del os.environ["JWT_SECRET_KEY_PREVIOUS"]

    @probe("QG-09", "Staging starts on memory, accepting the production site")
    def _():
        env = {"PATH": os.environ["PATH"], "JWT_SECRET_KEY": "k" * 40, "ENVIRONMENT": "staging"}
        return subprocess.run([sys.executable, "-c", "import api; api.init_db(); print('started')"], cwd=CODE, env=env, capture_output=True, text=True).stdout.strip() == "started"

    @probe("QG-09", "The security policy is fixed to the production API")
    def _():
        read = "import('./vercel.mjs').then(m => console.log(JSON.stringify(m.config)))"
        old = CODE / "dashboard/vercel.json"
        text = old.read_text() if old.exists() else subprocess.run(["node", "-e", read], cwd=CODE / "dashboard", env={**os.environ, "VITE_API_URL": "https://api-staging.quantumguard.site"}, capture_output=True, text=True).stdout
        return "https://api-staging.quantumguard.site" not in text

    @probe("QG-10", "A request's query without a filter returns other organizations' scans")
    def _():
        victim, attacker = person(client), person(client)
        api.db_save_scan(victim["id"], victim["email"], "secret-target", 1, 1)
        from services import scans
        real, scans.scope = scans.scope, lambda user: ("TRUE", {"user": user["id"], "org": None})        # a programming mistake
        try:
            return "secret-target" in client.get("/scans?limit=200", headers=attacker["head"]).text
        finally:
            scans.scope = real

    @probe("QG-10", "Rate limits live in one process and are lost at a restart")
    def _():
        return "Memory" in type(api.limiter._storage).__name__

    @probe("QG-10", "Any number of scans may run at once")
    def _():
        return not hasattr(api, "SCAN_SLOTS")

    @probe("QG-10", "Pages stop answering when 25 people read at once")
    def _():
        import threading
        p, codes = person(client), []

        def read():
            for _ in range(4):
                codes.append(client.get("/overview", headers=p["head"]).status_code)
        threads = [threading.Thread(target=read) for _ in range(25)]
        [t.start() for t in threads], [t.join() for t in threads]
        return set(codes) != {200}

for row in results:
    print("{:<6} {:<82} {}".format(*row))
sys.exit(any(r[2] != "ok" for r in results))
