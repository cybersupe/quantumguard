"""Accuracy on Java that names its algorithm indirectly, labelled by other people:

    python -m tests.accuracy.java_indirect <folder> [-v]

<folder> holds unpacked GitHub downloads (they are not copied into this repository):
  CryptoAPI-Bench/CryptoAPI-Bench   labels in CryptoAPI-Bench_details.xlsx, one per file (needs openpyxl)
  CROSSINGTUD/CamBench              labels in the folder names: truepositive or falsepositive, Corrected files are fine
One case is one answer: does the scanner report weak cryptography of the labelled kind for it, yes or no?
Findings of low confidence do not count.
"""

import glob
import os
import re
import shutil
import sys
import tempfile
from collections import defaultdict

from scanner.scan import scan_directory

KINDS = {"brokencrypto": {"DES", "RC4", "RC2", "IDEA", "BLOWFISH", "ECB_MODE"}, "brokenhash": {"MD5", "MD4", "MD2", "SHA1"}, "brokenmac": {"MD5", "SHA1"},
         "ecbcrypto": {"ECB_MODE", "DES"}, "ecbmode": {"ECB_MODE", "DES"}, "insecureasymmetriccrypto": {"RSA", "WEAK_KEY_SIZE"}}


def found_in(files: list[str]) -> set[str]:
    """Kinds of finding when these files are scanned as one small project."""
    with tempfile.TemporaryDirectory() as folder:
        for i, path in enumerate(files):
            os.makedirs(f"{folder}/src/app", exist_ok=True)
            shutil.copy(path, f"{folder}/src/app/{os.path.basename(path)}")
        return {f["vulnerability"] for f in scan_directory(folder) if f["confidence"] != "LOW"}


def used_with(path: str) -> list[str]:
    """The file and the helper classes of the same folder that it names."""
    text, out = open(path, encoding="utf-8", errors="ignore").read(), [path]
    for other in sorted(glob.glob(os.path.join(os.path.dirname(path), "*.java"))):
        name = os.path.basename(other)[:-5]
        if other != path and re.search(rf"\b{re.escape(name)}\b", text):
            out.append(other)
    return out


def cryptoapi_bench(root: str):
    import openpyxl
    sheet = openpyxl.load_workbook(os.path.join(root, "CryptoAPI-Bench_details.xlsx"), data_only=True)["Vulnerabilities"]
    labels = defaultdict(set)
    for row in sheet.iter_rows(min_row=2, values_only=True):
        if row[1] and isinstance(row[3], bool):
            labels[str(row[1]).strip().removesuffix(".java")].add(row[3])
    for path in sorted(glob.glob(os.path.join(root, "src/main/java/org/cryptoapi/bench/*/*.java"))):
        kind, name = path.split(os.sep)[-2], os.path.basename(path)[:-5]
        if kind in KINDS and name in labels:
            yield kind, True in labels[name], path


def cambench(root: str):
    base = os.path.join(root, "CamBench_Cap/src/main/java/org/cambench/cap")
    for path in sorted(glob.glob(base + "/**/*.java", recursive=True)):
        parts = os.path.relpath(path, base).split(os.sep)
        kind = parts[-2]
        if kind in KINDS and ("truepositive" in parts or "falsepositive" in parts):
            yield kind, "truepositive" in parts and not parts[-1].startswith("Corrected"), path


if __name__ == "__main__":
    base, verbose = sys.argv[1], "-v" in sys.argv
    for title, name, cases in (("CryptoAPI-Bench", "CryptoAPI-Bench_CryptoAPI-Bench", cryptoapi_bench), ("CamBench Cap", "CROSSINGTUD_CamBench", cambench)):
        rows = defaultdict(lambda: [0, 0, 0, 0])
        for kind, weak, path in cases(glob.glob(os.path.join(base, name, "*", ""))[0]):
            hit = bool(found_in(used_with(path)) & KINDS[kind])
            index = (0 if hit else 1) if weak else (2 if hit else 3)
            rows[kind][index] += 1
            if verbose and index in (1, 2):
                print("missed" if index == 1 else "wrong ", os.path.relpath(path, base)[-110:])
        total = [sum(r[i] for r in rows.values()) for i in range(4)]
        print(f"### {title}\n\n| Kind | Labelled weak | Caught | Missed | Labelled fine | Wrongly reported |\n|---|---|---|---|---|---|")
        for kind, (a, b, c, d) in [*sorted(rows.items()), ("**All**", total)]:
            print(f"| {kind} | {a + b} | {a} | {b} | {c + d} | {c} |")
        print(f"\nRecall {total[0] / max(1, total[0] + total[1]):.1%}, precision {total[0] / max(1, total[0] + total[2]):.1%}.\n")
