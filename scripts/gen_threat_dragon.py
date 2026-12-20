#!/usr/bin/env python3
"""Generate the OWASP Threat Dragon (v2) model from docs/threat-model.md.

The markdown table in section 3 of the threat model is the single source of
truth: every row becomes a threat on the diagram element named in its
"Element" column. Re-run after editing the table:

    python3 scripts/gen_threat_dragon.py

Open the output in Threat Dragon (desktop app or https://www.threatdragon.com)
with "Open an existing threat model".
"""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "threat-model.md"
OUTPUT = ROOT / "docs" / "threat-model" / "secureshop.threat-dragon.json"
NS = uuid.UUID("6f2a4c1e-6a43-4d4e-9a55-5ec0e5a0b0f1")  # stable ids across runs
VERSION = "2.2.0"

STRIDE = {
    "spoofing": "Spoofing",
    "tampering": "Tampering",
    "repudiation": "Repudiation",
    "info disclosure": "Information disclosure",
    "information disclosure": "Information disclosure",
    "dos": "Denial of service",
    "denial of service": "Denial of service",
    "eop": "Elevation of privilege",
    "elevation of privilege": "Elevation of privilege",
}
STATUS = {"M": "Mitigated", "P": "Open", "A": "Open"}
HIGH = {"T01", "T02", "T03", "T04", "T05", "T06", "T07", "T13", "T15"}
LOW = {"T18"}


def cid(name: str) -> str:
    return str(uuid.uuid5(NS, name))


# --- diagram elements: (key, shape, label, x, y, extra data) ---------------
ELEMENTS = [
    ("customer", "actor", "Customer browser", 40, 260, {}),
    ("operator", "actor", "Operator (kubectl / Argo CD UI)", 40, 560, {}),
    ("developer", "actor", "Developer", 40, 820, {}),
    ("payment", "actor", "Payment provider", 1180, 120, {}),
    ("frontend", "process", "Frontend (nginx)", 330, 250, {"isWebApplication": True}),
    ("products", "process", "Products API", 620, 160, {"isWebApplication": True}),
    (
        "orders",
        "process",
        "Orders API",
        620,
        380,
        {"isWebApplication": True, "handlesCardPayment": True},
    ),
    (
        "postgres",
        "store",
        "PostgreSQL",
        900,
        270,
        {"storesCredentials": False, "isEncrypted": False},
    ),
    (
        "vault",
        "store",
        "Vault (KV v2)",
        900,
        520,
        {"storesCredentials": True, "isEncrypted": True},
    ),
    ("k8s", "process", "Kubernetes API + Kyverno", 330, 560, {}),
    ("argocd", "process", "Argo CD", 620, 640, {}),
    ("falco", "process", "Falco (eBPF)", 900, 700, {}),
    ("ci", "process", "GitHub Actions CI", 330, 820, {}),
    ("repo", "store", "Git repository", 620, 860, {"isSigned": True}),
    ("ghcr", "store", "GHCR (images, signatures, SBOMs)", 900, 860, {"isSigned": True}),
]
FLOWS = [
    ("customer", "frontend", "HTTP /, /api/*", True),
    ("frontend", "products", "/api/products", False),
    ("frontend", "orders", "/api/orders", False),
    ("orders", "products", "POST /internal/products/:id/reserve", False),
    ("products", "postgres", "SQL", False),
    ("orders", "postgres", "SQL", False),
    ("orders", "payment", "authorize (API key)", True),
    ("vault", "products", "secret files (Vault Agent)", False),
    ("vault", "orders", "secret files (Vault Agent)", False),
    ("operator", "k8s", "kubectl / exec", False),
    ("argocd", "k8s", "apply manifests", False),
    ("repo", "argocd", "chart + env/* digests", True),
    ("developer", "repo", "git push (PR)", True),
    ("repo", "ci", "workflow trigger", True),
    ("ci", "ghcr", "push + cosign sign", True),
    ("k8s", "ghcr", "verify signature", True),
    ("falco", "k8s", "syscall events", False),
]
BOUNDARIES = [
    ("Internet (untrusted)", 10, 220, 250, 180),
    ("Namespace secureshop-<env> (default deny, PSS restricted)", 300, 130, 760, 380),
    ("Kubernetes cluster", 280, 100, 820, 700),
    ("Supply chain (GitHub, GHCR, Sigstore)", 300, 790, 780, 200),
]
# "Element" column of the markdown table -> diagram element (or flow) key
ELEMENT_MAP = {
    "products api": "products",
    "orders api": "orders",
    "frontend": "frontend",
    "postgresql": "postgres",
    "vault": "vault",
    "supply chain": "ci",
    "source repo": "repo",
    "all containers": "k8s",
    "cluster": "k8s",
    "argo cd / gitops": "argocd",
    "frontend → apis": "flow:frontend>products",
    "products internal api": "flow:orders>products",
}


def parse_threats() -> dict[str, list[dict]]:
    rows = [
        line
        for line in SOURCE.read_text(encoding="utf-8").splitlines()
        if re.match(r"^\| T\d{2} \|", line)
    ]
    by_element: dict[str, list[dict]] = {}
    for number, row in enumerate(rows, start=1):
        cols = [c.strip() for c in row.strip().strip("|").split("|")]
        tid, element, stride, threat, mitigation, verified, status = cols[:7]
        categories = [STRIDE[s.strip().lower()] for s in stride.split("/")]
        key = ELEMENT_MAP[element.lower()]
        state = status.split()[0]
        by_element.setdefault(key, []).append(
            {
                "id": cid(tid),
                "title": f"{tid}: {threat[:80]}",
                "status": STATUS[state],
                "severity": "High"
                if tid in HIGH
                else "Low"
                if tid in LOW
                else "Medium",
                "type": categories[0],
                "description": f"{threat}\n\nSTRIDE: {', '.join(categories)}",
                "mitigation": f"{mitigation}\n\nVerified by: {verified}\nStatus: {status}",
                "modelType": "STRIDE",
                "new": False,
                "number": number,
                "score": "",
            }
        )
    return by_element


def node(key, shape, label, x, y, extra, threats):
    kind = {"actor": "tm.Actor", "process": "tm.Process", "store": "tm.Store"}[shape]
    size = {"actor": (160, 80), "process": (120, 120), "store": (170, 80)}[shape]
    data = {
        "type": kind,
        "name": label,
        "description": "",
        "outOfScope": False,
        "reasonOutOfScope": "",
        "hasOpenThreats": any(t["status"] == "Open" for t in threats),
        "threats": threats,
    }
    if shape == "actor":
        data["providesAuthentication"] = False
    if shape == "process":
        data.update(
            {
                "privilegeLevel": "",
                "isWebApplication": False,
                "handlesCardPayment": False,
                "handlesGoodsOrServices": key in {"orders", "products"},
            }
        )
    if shape == "store":
        data.update(
            {
                "isALog": False,
                "isEncrypted": False,
                "isSigned": False,
                "storesCredentials": False,
                "storesInventory": key == "postgres",
            }
        )
    data.update(extra)
    return {
        "position": {"x": x, "y": y},
        "size": {"width": size[0], "height": size[1]},
        "attrs": {
            "text": {"text": label},
            "body": {"stroke": "#333333", "strokeWidth": 1.5, "strokeDasharray": None},
        },
        "visible": True,
        "shape": shape,
        "zIndex": 1,
        "id": cid(key),
        "data": data,
    }


def flow(src, dst, label, public, threats):
    return {
        "shape": "flow",
        "attrs": {
            "line": {
                "stroke": "#333333",
                "strokeWidth": 1.5,
                "strokeDasharray": None,
                "targetMarker": {"name": "block"},
                "sourceMarker": {"name": ""},
            }
        },
        "width": 200,
        "height": 100,
        "zIndex": 10,
        "connector": "smooth",
        "data": {
            "type": "tm.Flow",
            "name": label,
            "description": "",
            "outOfScope": False,
            "reasonOutOfScope": "",
            "protocol": "HTTPS" if public else "HTTP / TCP (in-cluster)",
            "isEncrypted": public,
            "isPublicNetwork": public,
            "hasOpenThreats": any(t["status"] == "Open" for t in threats),
            "threats": threats,
        },
        "id": cid(f"flow:{src}>{dst}"),
        "labels": [label],
        "source": {"cell": cid(src)},
        "target": {"cell": cid(dst)},
        "vertices": [],
    }


def boundary(name, x, y, w, h):
    return {
        "position": {"x": x, "y": y},
        "size": {"width": w, "height": h},
        "attrs": {"label": {"text": name}, "headerText": {"text": name}},
        "visible": True,
        "shape": "trust-boundary-box",
        "zIndex": -1,
        "id": cid(f"boundary:{name}"),
        "data": {
            "type": "tm.Boundary",
            "name": name,
            "description": "",
            "isTrustBoundary": True,
            "hasOpenThreats": False,
        },
    }


def main() -> None:
    threats = parse_threats()
    cells = [boundary(*b) for b in BOUNDARIES]
    cells += [
        node(k, s, lbl, x, y, extra, threats.get(k, []))
        for k, s, lbl, x, y, extra in ELEMENTS
    ]
    cells += [
        flow(s, d, lbl, pub, threats.get(f"flow:{s}>{d}", []))
        for s, d, lbl, pub in FLOWS
    ]
    total = sum(len(v) for v in threats.values())
    model = {
        "version": VERSION,
        "summary": {
            "title": "SecureShop",
            "owner": "SecureShop maintainers",
            "description": "Generated from docs/threat-model.md by scripts/gen_threat_dragon.py - edit the markdown, then re-run.",
            "id": 0,
        },
        "detail": {
            "contributors": [],
            "diagrams": [
                {
                    "id": 0,
                    "title": "SecureShop data flow (STRIDE)",
                    "diagramType": "STRIDE",
                    "placeholder": "New STRIDE diagram description",
                    "thumbnail": "./public/content/images/thumbnail.stride.jpg",
                    "version": VERSION,
                    "cells": cells,
                }
            ],
            "diagramTop": 1,
            "reviewer": "",
            "threatTop": total,
        },
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}: {len(cells)} cells, {total} threats")


if __name__ == "__main__":
    main()
