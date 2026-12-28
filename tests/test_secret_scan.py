"""QG-10: the history scan finds credentials and never prints them."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
spec = importlib.util.spec_from_file_location("secret_scan", ROOT / "ops/secret_scan.py")
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)
# Put together here, so that this file does not contain anything that looks like a credential
FAKES = {"AWS access key": "AKIA" + "Q" * 16, "GitHub token": "ghp_" + "a1" * 18, "Stripe key": "sk_" + "live_" + "a1" * 12, "Neon or Render key": "npg_" + "a1" * 8, "Zoho token": "1000." + "ab" * 16 + "." + "cd" * 16,
         "database address with password": "postgresql" + "://app:" + "hunter22" + "@db.example.com/x", "Google OAuth secret": "GOCSPX" + "-" + "a1" * 12, "private key header": "-----BEGIN " + "PRIVATE KEY-----"}


@pytest.mark.parametrize("kind", FAKES)
def test_each_kind_is_found_in_old_commits(kind):
    found = scan.findings(["commit 0123456789abcdef", "+++ b/old.py", f"+x = '{FAKES[kind]}'", "+++ b/new.py", "+fine"])
    assert (kind, "0123456789", "old.py") in found.values()


def test_a_removed_secret_in_the_history_still_counts_and_is_not_printed(tmp_path, monkeypatch, capsys):
    git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@localhost", *a], cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    for text in (FAKES["GitHub token"], "clean"):
        (tmp_path / "a.txt").write_text(text + "\n")
        git("add", "."), git("commit", "-qm", "x")
    monkeypatch.setattr(scan, "ROOT", tmp_path), monkeypatch.setattr(scan, "KNOWN", tmp_path / "none")
    assert scan.main() == 1
    out = capsys.readouterr().out
    assert "GitHub token" in out and FAKES["GitHub token"][4:] not in out
