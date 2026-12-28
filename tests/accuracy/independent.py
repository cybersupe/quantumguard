"""Accuracy on code labelled by other people: python -m tests.accuracy.independent <folder>

<folder> holds unpacked downloads of these public projects (they are not copied into this repository):
  OWASP-Benchmark/BenchmarkJava, OWASP-Benchmark/BenchmarkPython, semgrep/semgrep-rules
Their labels were written by their authors for their own purposes, without knowledge of our rules.
"""

import csv
import glob
import os
import re
import sys
from collections import defaultdict

from scanner.js_ast_scanner import scan_js_file
from scanner.scan import JS_EXTENSIONS, load_settings, scan_file

WEAK = {"crypto": {"DES", "RC4", "ECB_MODE", "BLOWFISH", "WEAK_KEY_SIZE"}, "hash": {"MD5", "MD4", "SHA1"}}


def names(path, show, settings=None):
    ext = os.path.splitext(path)[1]
    found = scan_js_file(path, show) if ext in JS_EXTENSIONS else scan_file(path, show, settings)
    from scanner.scan import canonical_name
    return [(f["line"], canonical_name(f["vulnerability"])) for f in found]


def owasp(root, expected, pattern):
    """Each case is one file labelled really vulnerable or not. Categories in scope: crypto and hash."""
    settings = load_settings(root)
    rows = defaultdict(lambda: [0, 0, 0, 0])      # caught, missed, wrongly reported, correctly silent
    problems = []
    for line in csv.reader(open(expected)):
        if len(line) < 3 or line[1] not in WEAK:
            continue
        path = glob.glob(os.path.join(root, pattern.format(line[0])), recursive=True)[0]
        hit = bool({n for _, n in names(path, os.path.basename(path).replace("Test", "Case"), settings)} & WEAK[line[1]])
        real = line[2] == "true"
        rows[line[1]][(0 if hit else 1) if real else (2 if hit else 3)] += 1
        if hit != real:
            problems.append((line[0], line[1], "missed" if real else "wrong"))
    return dict(rows), problems


# Semgrep rule name -> our names. Rules about topics we do not cover (cookies, injection, ...) are left out.
RULES = [
    (r"md5", {"MD5"}), (r"sha-?1", {"SHA1"}), (r"\bdes\b|des-|tripledes|3des|desede", {"DES"}), (r"rc4|arc4", {"RC4"}), (r"blowfish", {"BLOWFISH"}),
    (r"ecb", {"ECB_MODE"}), (r"rsa.*(key|size|bits|padding)|weak-rsa|insufficient-rsa|use-of-weak-rsa", {"RSA", "WEAK_KEY_SIZE"}),
    (r"(ssl|tls).*(version|v3|minversion|verify|verification|disabled|insecure|cert)|unverified-ssl|disabled-cert|bypass-tls|missing-ssl-min", {"WEAK_TLS"}),
    (r"jwt.*none|unverified-jwt|jwt.*unverified", {"JWT_NONE_ALG"}),
]
SKIP = re.compile(r"mongo|sql|nginx|terraform|csharp|php|ruby|scala|kotlin|weak-hashes|websocket|request.*http|unencrypted|used-as-password|missing-ssl-min")


def semgrep(root):
    rows, problems = defaultdict(lambda: [0, 0, 0, 0]), []
    for path in sorted(glob.glob(os.path.join(root, "**", "*.*"), recursive=True)):
        ext = os.path.splitext(path)[1]
        if ext not in (".py", ".js", ".ts", ".java", ".go") or ".test." in path or ".fixed." in path:      # ".fixed." files hold the corrected code under the old labels
            continue
        lines = open(path, encoding="utf-8", errors="ignore").read().split("\n")
        marks = []
        for i, text in enumerate(lines):
            m = re.match(r"\s*(?://|#)\s*(ruleid|ok)\s*:\s*([\w.-]+)", text)
            if m and not SKIP.search(m.group(2).lower()):
                want = next((w for r, w in RULES if re.search(r, m.group(2).lower())), None)
                if want:
                    marks.append((i, m.group(1), m.group(2), want))
        if not marks:
            continue
        found = names(path, "src/app" + ext)
        for i, kind, rule, want in marks:
            if kind == "ok" and "RSA" in want:
                continue        # "ok" there means a long key. RSA of any length is a quantum finding
            after = i + 1
            while after < len(lines) and re.match(r"\s*(//|#)|\s*$", lines[after]):
                after += 1
            # the label sits above a statement, which may span a few lines
            depth, end = 0, after
            while end < min(after + 8, len(lines)):
                depth += lines[end].count("(") + lines[end].count("{") - lines[end].count(")") - lines[end].count("}")
                if depth <= 0:
                    break
                end += 1
            hit = any(after + 1 <= n <= end + 1 and name in want for n, name in found)
            index = (0 if hit else 1) if kind == "ruleid" else (2 if hit else 3)
            rows[{".py": "Python", ".java": "Java", ".go": "Go"}.get(ext, "JavaScript / TypeScript")][index] += 1
            if index in (1, 2):
                problems.append((os.path.relpath(path, root) + f":{after + 1}", rule, "missed" if index == 1 else "wrong", lines[after].strip()[:110]))
    return dict(rows), problems


def show(title, rows):
    total = [sum(r[i] for r in rows.values()) for i in range(4)]
    print(f"### {title}\n\n| Group | Labelled weak | Caught | Missed | Labelled fine | Wrongly reported |\n|---|---|---|---|---|---|")
    for name, (a, b, c, d) in [*sorted(rows.items()), ("**All**", total)]:
        print(f"| {name} | {a + b} | {a} | {b} | {c + d} | {c} |")
    print(f"\nRecall {total[0] / max(1, total[0] + total[1]):.1%}, precision {total[0] / max(1, total[0] + total[2]):.1%}.\n")


if __name__ == "__main__":
    base, verbose = sys.argv[1], "-v" in sys.argv
    root = lambda n: glob.glob(os.path.join(base, f"{n}*", "*", ""))[0]  # noqa: E731
    java, python = root("OWASP-Benchmark_BenchmarkJava"), root("OWASP-Benchmark_BenchmarkPython")
    for title, (rows, problems) in (
        ("OWASP Benchmark for Java 1.2", owasp(java, java + "expectedresults-1.2.csv", "src/main/java/**/{}.java")),
        ("OWASP Benchmark for Python 0.1", owasp(python, python + "expectedresults-0.1.csv", "**/{}.py")),
        ("Semgrep community rule tests", semgrep(root("semgrep_semgrep-rules")))):
        show(title, rows)
        if verbose:
            for p in problems[:70]:
                print("   ", *p, sep=" | ")
