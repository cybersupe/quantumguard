"""How much can one server take? For a local or staging server of our own, never for anyone else's.

    python tests/load_test.py http://127.0.0.1:8099 [seconds per step]
Start that server with TRUSTED_PROXY_HOPS=1, so each made-up visitor has its own address and limit, and an empty database.
"""

import io
import json
import random
import statistics
import sys
import threading
import time
import uuid
import zipfile
from collections import Counter
from urllib.parse import urlsplit

import requests

API = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else sys.exit(__doc__)
STEP = int(sys.argv[2]) if len(sys.argv) > 2 else 15
if urlsplit(API).hostname not in ("127.0.0.1", "localhost") and "staging" not in urlsplit(API).hostname:
    sys.exit("Only for a local server or one whose name contains 'staging'.")


def project() -> bytes:
    """About 200 files and 1 MB of code, a small real repository."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(200):
            z.writestr(f"app/m{i}.py", f"import hashlib\n\ndef f{i}(data):\n    value = hashlib.sha256(data).hexdigest()\n    return value\n\n" * 45)
        z.writestr("app/keys.py", "from Crypto.PublicKey import RSA\nkey = RSA.generate(3072)\n")
    return out.getvalue()


ZIP = project()


def visitor() -> dict:
    return {"X-Forwarded-For": f"10.{random.randrange(256)}.{random.randrange(256)}.{random.randrange(1, 255)}"}


def sign_up() -> dict:
    body = {"email": f"{uuid.uuid4().hex}@load.example", "password": uuid.uuid4().hex}
    return {"Authorization": "Bearer " + requests.post(f"{API}/auth/register", json=body, headers=visitor(), timeout=60).json()["access_token"]}


def read(session, who):
    return session.get(API + random.choice(["/auth/me", "/scans", "/overview", "/inventory", "/notifications"]), headers=who, timeout=60)


def scan(session, _who):
    return session.post(f"{API}/public-scan-zip", files={"file": ("p.zip", ZIP)}, headers=visitor(), timeout=120)


def run(name: str, work, people: int, accounts: list) -> dict:
    times, codes, stop, lock = [], Counter(), time.monotonic() + STEP, threading.Lock()

    def person(i):
        with requests.Session() as session:
            while time.monotonic() < stop:
                start = time.monotonic()
                try:
                    code = work(session, accounts[i % len(accounts)]).status_code
                except requests.RequestException as exc:
                    code = type(exc).__name__
                with lock:
                    times.append(time.monotonic() - start)
                    codes[str(code)] += 1
    began = time.monotonic()
    threads = [threading.Thread(target=person, args=(i,)) for i in range(people)]
    [t.start() for t in threads], [t.join() for t in threads]
    good = codes["200"]
    cut = statistics.quantiles(times, n=100) if len(times) > 1 else times * 99
    return {"step": name, "at once": people, "answers": len(times), "good per second": round(good / (time.monotonic() - began), 1),
            "median ms": round(cut[49] * 1000), "95% under ms": round(cut[94] * 1000), "codes": dict(codes)}


if __name__ == "__main__":
    accounts = [sign_up() for _ in range(10)]
    for people in (5, 20, 60):
        print(json.dumps(run("read pages", read, people, accounts)), flush=True)
    for people in (1, 2, 6, 20):
        print(json.dumps(run("scan a ZIP of 200 files", scan, people, accounts)), flush=True)
    print(json.dumps(run("read pages after that", read, 5, accounts)))
