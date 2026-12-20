#!/usr/bin/env python3
"""Fail the build when Semgrep reports ERROR-severity findings.

WARNING/INFO findings are still uploaded to the GitHub Security tab (SARIF)
but do not block the pipeline.
"""

import json
import sys


def main(path: str) -> int:
    with open(path, encoding="utf-8") as handle:
        report = json.load(handle)
    blocking = [
        r for r in report.get("results", []) if r["extra"].get("severity") == "ERROR"
    ]
    others = len(report.get("results", [])) - len(blocking)
    for result in blocking:
        print(
            f"::error file={result['path']},line={result['start']['line']},"
            f"title=Semgrep {result['check_id'].split('.')[-1]}::{result['extra']['message'].strip()}"
        )
    print(
        f"Semgrep: {len(blocking)} blocking (ERROR) finding(s), {others} non-blocking."
    )
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
