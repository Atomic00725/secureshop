#!/usr/bin/env python3
"""Print a Markdown table of findings per scanner from downloaded CI reports."""

from __future__ import annotations

import glob
import json
import os
import sys
from collections import Counter


def sarif_counts(path: str) -> Counter:
    counts: Counter = Counter()
    with open(path, encoding="utf-8") as handle:
        sarif = json.load(handle)
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            counts[result.get("level", "warning")] += 1
    return counts


def main(root: str) -> None:
    rows = []
    for path in sorted(glob.glob(os.path.join(root, "**", "*.sarif"), recursive=True)):
        counts = sarif_counts(path)
        rows.append(
            (os.path.basename(path), counts["error"], counts["warning"], counts["note"])
        )
    if not rows:
        print("\n_No SARIF reports were produced._")
        return
    print("\n### Findings by scanner (SARIF)")
    print("| Report | error | warning | note |")
    print("|---|---|---|---|")
    for name, err, warn, note in rows:
        print(f"| {name} | {err} | {warn} | {note} |")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "reports")
