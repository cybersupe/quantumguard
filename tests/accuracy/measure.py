"""Measure detection accuracy: python -m tests.accuracy.measure"""

import os
import tempfile
from collections import defaultdict

from scanner.scan import scan_directory
from tests.accuracy import corpus, holdout

LANGUAGE = {"py": "Python", "js": "JavaScript / TypeScript", "ts": "JavaScript / TypeScript", "java": "Java",
            "go": "Go", "rs": "Rust", "c": "C / C++", "cpp": "C / C++"}
# Two names that describe the same line: either is a correct report of a classical signature
SAME = {"SHA256_SIGNED": {"RSA", "ECC", "SHA256_SIGNED"}}


def measure(cases):
    """Return ({language: [caught, expected, wrong]}, [(file, code, missed, wrong)])."""
    totals, errors = defaultdict(lambda: [0, 0, 0]), []
    for name, code, expected in cases:
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                handle.write(code + "\n")
            found = {f["vulnerability"] for f in scan_directory(folder)}
        missed = {e for e in expected if not found & SAME.get(e, {e})}
        wrong = found - set().union(*(SAME.get(e, {e}) for e in expected))
        row = totals[LANGUAGE[name.rsplit(".", 1)[1]]]
        row[0] += len(expected) - len(missed)
        row[1] += len(expected)
        row[2] += len(wrong)
        if missed or wrong:
            errors.append((name, code, missed, wrong))
    return dict(totals), errors


def rates(totals):
    caught, expected, wrong = (sum(row[i] for row in totals.values()) for i in range(3))
    return caught / expected, caught / (caught + wrong)


if __name__ == "__main__":
    for title, cases in (("Tuning set", corpus.CASES), ("Holdout set", holdout.CASES)):
        totals, errors = measure(cases)
        print(f"## {title}\n\n| Language | Caught | Missed | Wrongly reported |\n|---|---|---|---|")
        for language, (caught, expected, wrong) in totals.items():
            print(f"| {language} | {caught} of {expected} | {expected - caught} | {wrong} |")
        recall, precision = rates(totals)
        print(f"\n{len(cases)} snippets. Recall {recall:.1%}, precision {precision:.1%}.\n")
        for name, code, missed, wrong in errors:
            print(f"- `{name}` missed={sorted(missed)} wrong={sorted(wrong)}: `{code.splitlines()[-1][:110]}`")
        print()
