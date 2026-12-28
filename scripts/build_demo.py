"""Rebuild the dashboard demo from a real scan of examples/sample-app."""

import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.scan import (  # noqa: E402
    calculate_score, generate_scan_summary, generate_score_explanation, scan_directory)

OUTPUT = os.path.join(ROOT, "dashboard", "src", "demoResult.json")


def build():
    folder = os.path.join(ROOT, "examples", "sample-app")
    findings = scan_directory(folder)
    score = calculate_score(findings)
    summary = generate_scan_summary(folder, findings, time.time())
    summary["scan_time"] = "under 1s"
    return {"_isDemo": True, "quantum_readiness_score": score, "total_findings": len(findings),
            "score_explanation": generate_score_explanation(findings, score),
            "scan_summary": summary, "findings": findings}


if __name__ == "__main__":
    with open(OUTPUT, "w", encoding="utf-8") as handle:
        json.dump(build(), handle, indent=1)
        handle.write("\n")
