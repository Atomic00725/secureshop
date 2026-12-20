#!/usr/bin/env python3
"""Import CI scanner reports into DefectDojo (API v2, reimport-scan).

Usage (CI or local):
  DEFECTDOJO_URL=https://dojo.example.com DEFECTDOJO_TOKEN=... \
    python3 scripts/defectdojo_import.py --reports reports --product SecureShop --engagement "CI main"

Locally, download a run's artifacts first:
  gh run download <run-id> --pattern 'reports-*' --dir reports

Product, engagement and test are auto-created (auto_create_context) and
re-imports deduplicate findings, so running it on every build is safe.
Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import glob
import json
import mimetypes
import os
import sys
import urllib.request
import uuid

# report filename pattern -> DefectDojo parser ("scan_type")
SCAN_TYPES = [
    ("gitleaks.sarif", "SARIF"),
    ("semgrep.json", "Semgrep JSON Report"),
    ("trivy-fs.json", "Trivy Scan"),
    ("trivy-image-*.json", "Trivy Scan"),
    ("pip-audit.json", "pip-audit Scan"),
    ("npm-audit.json", "NPM Audit v7+ Scan"),
    ("results_sarif.sarif", "SARIF"),          # Checkov
    ("trivy-config.sarif", "SARIF"),
    ("zap-baseline.json", "ZAP Scan"),
    ("zap-api.json", "ZAP Scan"),
]


def multipart(fields: dict[str, str], file_field: str, file_path: str) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    lines: list[bytes] = []
    for name, value in fields.items():
        lines += [f"--{boundary}".encode(), f'Content-Disposition: form-data; name="{name}"'.encode(), b"", str(value).encode()]
    mime = mimetypes.guess_type(file_path)[0] or "application/octet-stream"
    with open(file_path, "rb") as handle:
        content = handle.read()
    lines += [
        f"--{boundary}".encode(),
        f'Content-Disposition: form-data; name="{file_field}"; filename="{os.path.basename(file_path)}"'.encode(),
        f"Content-Type: {mime}".encode(),
        b"",
        content,
        f"--{boundary}--".encode(),
        b"",
    ]
    return b"\r\n".join(lines), f"multipart/form-data; boundary={boundary}"


def upload(url: str, token: str, fields: dict[str, str], report: str) -> dict:
    body, content_type = multipart(fields, "file", report)
    request = urllib.request.Request(
        f"{url.rstrip('/')}/api/v2/reimport-scan/",
        data=body,
        method="POST",
        headers={"Authorization": f"Token {token}", "Content-Type": content_type},
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310 - URL is operator-provided
        return json.loads(response.read() or b"{}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--reports", default="reports")
    parser.add_argument("--product", default="SecureShop")
    parser.add_argument("--product-type", default="Web Applications")
    parser.add_argument("--engagement", default="CI")
    parser.add_argument("--build-id", default="")
    parser.add_argument("--commit", default="")
    parser.add_argument("--branch", default="")
    args = parser.parse_args()

    url, token = os.environ.get("DEFECTDOJO_URL", ""), os.environ.get("DEFECTDOJO_TOKEN", "")
    if not url or not token:
        print("DEFECTDOJO_URL / DEFECTDOJO_TOKEN not set; skipping import.")
        return 0

    imported = 0
    for pattern, scan_type in SCAN_TYPES:
        for report in sorted(glob.glob(os.path.join(args.reports, "**", pattern), recursive=True)):
            fields = {
                "scan_type": scan_type,
                "product_name": args.product,
                "product_type_name": args.product_type,
                "engagement_name": args.engagement,
                "test_title": os.path.basename(report),
                "auto_create_context": "true",
                "deduplication_on_engagement": "true",
                "close_old_findings": "true",
                "active": "true",
                "verified": "false",
                "minimum_severity": "Info",
                "build_id": args.build_id,
                "commit_hash": args.commit,
                "branch_tag": args.branch,
            }
            try:
                result = upload(url, token, fields, report)
                print(f"imported {report} as '{scan_type}' -> test {result.get('test_id', '?')}")
                imported += 1
            except Exception as exc:  # noqa: BLE001 - report and continue with other files
                print(f"::warning::DefectDojo import failed for {report}: {exc}")
    print(f"{imported} report(s) imported into DefectDojo product '{args.product}'.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
