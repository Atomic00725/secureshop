#!/usr/bin/env python3
"""Convert OWASP ZAP JSON reports into one SARIF 2.1.0 file.

ZAP findings point at URLs, but GitHub code scanning needs file locations, so
each alert is mapped to the source that serves that URL (products API, orders
API or the nginx frontend). The URL, parameter and evidence stay in the message.
"""

from __future__ import annotations

import argparse
import json
import os
import re
from urllib.parse import urlparse

RISK_TO_LEVEL = {"3": "error", "2": "error", "1": "warning", "0": "note"}
RISK_TO_SCORE = {"3": "8.0", "2": "5.5", "1": "3.0", "0": "0.0"}

SOURCE_FOR_PATH = [
    (re.compile(r"^/api/products"), "services/products/app/main.py"),
    (re.compile(r"^/api/orders"), "services/orders/src/app.js"),
]
DEFAULT_SOURCE = "services/frontend/nginx/default.conf"


def strip_html(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "").strip()


def source_for(uri: str) -> str:
    path = urlparse(uri).path
    for pattern, source in SOURCE_FOR_PATH:
        if pattern.search(path):
            return source
    return DEFAULT_SOURCE


def convert(reports: list[str]) -> dict:
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for report_path in reports:
        if not os.path.exists(report_path):
            continue
        with open(report_path, encoding="utf-8") as handle:
            report = json.load(handle)
        for site in report.get("site", []):
            for alert in site.get("alerts", []):
                rule_id = f"zap-{alert.get('pluginid')}"
                risk = str(alert.get("riskcode", "0"))
                rules.setdefault(
                    rule_id,
                    {
                        "id": rule_id,
                        "name": re.sub(r"\W+", "", alert.get("alert", rule_id).title()),
                        "shortDescription": {"text": alert.get("alert", rule_id)},
                        "fullDescription": {
                            "text": strip_html(alert.get("desc"))[:1000]
                        },
                        "help": {"text": strip_html(alert.get("solution"))[:1000]},
                        "properties": {
                            "security-severity": RISK_TO_SCORE.get(risk, "0.0"),
                            "tags": ["security", "dast", f"CWE-{alert.get('cweid')}"],
                        },
                    },
                )
                for instance in alert.get("instances", [])[:20]:
                    uri = instance.get("uri", "")
                    detail = ", ".join(
                        f"{key}={instance[key]!r}"
                        for key in ("method", "param", "attack", "evidence")
                        if instance.get(key)
                    )
                    results.append(
                        {
                            "ruleId": rule_id,
                            "level": RISK_TO_LEVEL.get(risk, "note"),
                            "message": {
                                "text": f"{alert.get('alert')} at {uri} ({detail})"
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": source_for(uri)},
                                        "region": {"startLine": 1},
                                    }
                                }
                            ],
                            "partialFingerprints": {
                                "zapAlert": f"{rule_id}:{urlparse(uri).path}:{instance.get('param', '')}"
                            },
                        }
                    )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "OWASP ZAP",
                        "informationUri": "https://www.zaproxy.org/",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    sarif = convert(args.reports)
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(sarif, handle, indent=2)
    print(f"{len(sarif['runs'][0]['results'])} ZAP result(s) written to {args.output}")


if __name__ == "__main__":
    main()
