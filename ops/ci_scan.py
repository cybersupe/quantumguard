"""The work of action.yml: sends the files that Git tracks to QuantumGuard and shows the result in GitHub.

Standard library only. Settings: QG_API_KEY, QG_API_URL, QG_FAIL_ON (weak, quantum or never) and QG_PATH."""

import io
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

# Broken only by a quantum computer. The same list as QUANTUM in services/store.py; a test compares them
QUANTUM = {"RSA", "ECC", "ECC_MODERN", "DH", "DSA", "SHA256_SIGNED", "WEAK_KEY_SIZE"}
LIMIT = 10 * 1024 * 1024


def pack(root: Path) -> bytes:
    """Only tracked files, so build output and local secrets stay here. Links are left out."""
    names = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name in filter(None, names):
            file = root / name
            if file.is_file() and not file.is_symlink() and file.stat().st_size <= 1024 * 1024:
                z.write(file, name)
    return out.getvalue()


def ask(url: str, key: str, name: str, data: bytes, tries: int = 4) -> dict:
    edge = uuid.uuid4().hex
    body = f'--{edge}\r\nContent-Disposition: form-data; name="file"; filename="{name}.zip"\r\nContent-Type: application/zip\r\n\r\n'.encode() + data + f"\r\n--{edge}--\r\n".encode()
    headers = {"Content-Type": f"multipart/form-data; boundary={edge}", "User-Agent": "quantumguard-action", **({"X-API-Key": key} if key else {})}
    for n in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url + "/public-scan-zip", body, headers), timeout=180) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            if e.code not in (429, 502, 503, 504) or n == tries - 1:
                try:
                    text = json.loads(text).get("detail", text)
                except ValueError:
                    pass
                raise SystemExit(f"QuantumGuard answered {e.code}: {str(text)[:300]}")
        except (urllib.error.URLError, TimeoutError) as e:
            if n == tries - 1:
                raise SystemExit(f"QuantumGuard cannot be reached: {e}")
        time.sleep(float(os.getenv("QG_WAIT", "20")) * (n + 1))
    raise SystemExit("QuantumGuard cannot be reached")


def clean(value) -> str:
    """File names come from the repository: they must not add workflow commands of their own."""
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(",", "%2C").replace(":", "%3A")


def cell(value) -> str:
    return "".join(c for c in str(value) if c.isprintable()).replace("|", "\\|").replace("`", "'")


def main() -> int:
    url, fail_on = os.environ["QG_API_URL"].rstrip("/"), os.getenv("QG_FAIL_ON", "weak")
    if fail_on not in ("weak", "quantum", "never"):
        raise SystemExit("fail-on must be weak, quantum or never")
    if not url.startswith("https://") and not url.startswith("http://127.0.0.1:"):
        raise SystemExit("api-url must start with https://")
    root = Path(os.getenv("QG_PATH", ".")).resolve()
    data = pack(root)
    if len(data) > LIMIT:
        raise SystemExit("The packed files are over 10 MB. Set path to a smaller folder")
    r = ask(url, os.getenv("QG_API_KEY", ""), os.getenv("GITHUB_REPOSITORY", root.name).split("/")[-1], data)
    found = [f for f in r["findings"] if f["confidence"] != "LOW" and not f.get("is_library_file")]
    later = [f for f in found if f["vulnerability"] in QUANTUM]
    weak = [f for f in found if f["vulnerability"] not in QUANTUM]
    unread = (r.get("coverage") or {}).get("complete") is False
    for kind, group, text in (("error" if fail_on != "never" else "warning", weak, "is weak today"), ("error" if fail_on == "quantum" else "warning", later, "must be replaced by the end of 2030")):
        for f in group[:10]:            # GitHub shows ten of each kind
            print(f"::{kind} file={clean(f['file'])},line={int(f['line'])},title=QuantumGuard::{clean(f['vulnerability'])} {text}")
    lines = ["## QuantumGuard", "", f"**{len(weak)}** to fix now, **{len(later)}** to replace by the end of 2030. Score: {'at most ' if unread else ''}{r['quantum_readiness_score']} of 100.", ""]
    if found:
        lines += ["| Where | What | When |", "|---|---|---|", *(f"| `{cell(f['file'])}:{int(f['line'])}` | {cell(f['vulnerability'])} | {'By the end of 2030' if f in later else 'Now'} |" for f in [*weak, *later][:50])]
        lines += [f"\n{len(found) - 50} more are not shown."] if len(found) > 50 else []
    if unread:
        lines += ["", "Some files were not read, so there may be more."]
    lines += ["", "No match is not proof that code is safe. This is a scan, not a security audit."]
    for variable, text in (("GITHUB_STEP_SUMMARY", "\n".join(lines)), ("GITHUB_OUTPUT", f"score={r['quantum_readiness_score']}\nweak={len(weak)}\nquantum={len(later)}")):
        if os.getenv(variable):
            with open(os.environ[variable], "a", encoding="utf-8") as out:
                out.write(text + "\n")
    print("\n".join(lines))
    return int(fail_on != "never" and bool(weak) or fail_on == "quantum" and bool(later))


if __name__ == "__main__":
    sys.exit(main())
