"""Looks for credentials in every line ever added to this repository, on every branch. Prints where, never what.

    python ops/secret_scan.py            exit code 1 if something is not in ops/known-secrets.txt
Known entries are old findings that a person has judged: the reason stands beside each. Knowing one is not fixing it:
a real secret that was ever public must be replaced at its provider, because history cannot be un-published.
"""

import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parent.parent
KNOWN = ROOT / "ops/known-secrets.txt"
RULES = {
    "private key": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\\n|\s)*[A-Za-z0-9+/=]{40,}", "private key header": r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
    "AWS access key": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b", "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})", "Stripe key": r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}", "Stripe webhook secret": r"\bwhsec_[A-Za-z0-9+/]{20,}",
    "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "Google API key": r"\bAIza[A-Za-z0-9_-]{35}", "Google OAuth secret": r"\bGOCSPX-[A-Za-z0-9_-]{20,}", "service account": r'"private_key_id"\s*:\s*"[0-9a-f]{40}"',
    "database address with password": r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^\s:/@'\"${}<>]+:[^\s@'\"${}<>]{4,}@[^\s'\"/]+", "Zoho token": r"\b1000\.[0-9a-f]{32}\.[0-9a-f]{32}\b",
    "session token": r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{20,}", "Neon or Render key": r"\b(?:napi_[a-z0-9]{40,}|rnd_[A-Za-z0-9]{25,}|npg_[A-Za-z0-9]{10,})", "QuantumGuard key": r"\bqgk_[A-Za-z0-9_-]{43}\b",
    "AI service key": r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{30,}", "npm or PyPI token": r"\b(?:npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,})",
    "secret written in code": r"(?i)\b(?:secret|secret_key|api_key|apikey|password|passwd|token)[\"']?\s*[:=]\s*[\"'][A-Za-z0-9+/_=.-]{20,}[\"']",
}
COMPILED = [(kind, re.compile(pattern)) for kind, pattern in RULES.items()]


def mark(kind: str, value: str) -> str:
    return hashlib.sha256(f"{kind}|{value}".encode()).hexdigest()[:16]


def known() -> dict:
    lines = KNOWN.read_text().splitlines() if KNOWN.exists() else []
    return {line.split(None, 1)[0]: line.split(None, 1)[1] for line in lines if line.strip() and not line.startswith("#")}


def findings(text) -> dict:
    """{mark: (kind, commit, file)} for the added lines of `git log -p` output."""
    commit, file, out = "", "", {}
    for line in text:
        if line.startswith("commit "):
            commit = line[7:17]
        elif line.startswith("+++ "):
            file = line[6:].strip()
        elif line.startswith("+"):
            for kind, pattern in COMPILED:
                for m in pattern.finditer(line[:20_000]):
                    out[mark(kind, m.group(0))] = (kind, commit, file)          # the oldest wins, because log runs backwards
    return out


def main() -> int:
    log = subprocess.Popen(["git", "log", "--all", "-p", "--no-color", "--no-ext-diff", "--no-textconv", "-U0", "--format=commit %H"], cwd=ROOT, stdout=subprocess.PIPE, text=True, errors="replace")
    found, accepted = findings(log.stdout), known()
    if log.wait():
        sys.exit("git log failed")
    commits = subprocess.run(["git", "rev-list", "--all", "--count"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    new = {k: v for k, v in found.items() if k not in accepted}
    print(f"{commits} commits read. {len(found)} places look like a credential: {len(found) - len(new)} known, {len(new)} new.")
    for k, (kind, commit, file) in sorted(new.items(), key=lambda i: i[1]):
        print(f"  NEW  {k}  {kind}, first in {commit} {file}")
    return bool(new)


if __name__ == "__main__":
    sys.exit(main())
