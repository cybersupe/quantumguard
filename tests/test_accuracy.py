"""Detection accuracy must not drop. See docs/ACCURACY.md for what these numbers do and do not show."""

import pytest

from scanner.scan import scan_directory
from tests.accuracy import corpus, holdout
from tests.accuracy.measure import measure, rates


@pytest.mark.parametrize("cases", [corpus.CASES, holdout.CASES], ids=["tuning", "holdout"])
def test_labelled_snippets(cases):
    totals, errors = measure(cases)
    recall, precision = rates(totals)
    assert recall >= 0.97 and precision >= 0.97, errors


@pytest.mark.parametrize("code", [
    "# key = RSA.generate(3072)\n",
    'def f():\n    """Uses hashlib.sha1 on old systems."""\n',
])
def test_comments_and_docstrings_are_not_use(tmp_path, code):
    (tmp_path / "a.py").write_text(code)
    assert scan_directory(str(tmp_path)) == []


def test_secret_in_a_comment_is_still_exposed(tmp_path):
    (tmp_path / "a.py").write_text('# api_key = "Zk39fjQ02mvLs81xTq77Bd4e"\n')
    assert {f["vulnerability"] for f in scan_directory(str(tmp_path))} == {"HARDCODED_SECRET"}


def test_dashboard_demo_is_real_scanner_output():
    import json
    from scripts.build_demo import OUTPUT, build
    with open(OUTPUT, encoding="utf-8") as handle:
        assert json.load(handle) == json.loads(json.dumps(build())), "run python scripts/build_demo.py"
