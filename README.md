# SecureShop: a secure delivery pipeline for a microservice app

[![ci](https://github.com/Atomic00725/secureshop/actions/workflows/ci.yml/badge.svg)](https://github.com/Atomic00725/secureshop/actions/workflows/ci.yml)
[![codeql](https://github.com/Atomic00725/secureshop/actions/workflows/codeql.yml/badge.svg)](https://github.com/Atomic00725/secureshop/actions/workflows/codeql.yml)

A deliberately small shop: a **products** API (Python/FastAPI), an **orders**
API (Node.js/Express), an nginx **frontend** and **PostgreSQL**. The app is
small on purpose; the subject is the delivery pipeline around it. Each SDLC
stage has an automated security control that **blocks** the change when it fails.

The first commits planted four flaws: a SQL injection, a hardcoded secret, a
critically outdated dependency, and root containers on fat images. They show
the pipeline catching each one and the "before → after" of every fix:
**[docs/findings.md](docs/findings.md)**.

## Security controls per stage

| Stage | Control | Tools | Where | Blocks on |
| --- | --- | --- | --- | --- |
| Plan | Threat model + security requirements | STRIDE, OWASP Threat Dragon | [docs/threat-model.md](docs/threat-model.md), [docs/security-requirements.md](docs/security-requirements.md) | review |
| Code | Secret scanning before commit, protected `main`, signed commits | pre-commit, gitleaks, rulesets | [.pre-commit-config.yaml](.pre-commit-config.yaml), [scripts/setup-github-protection.sh](scripts/setup-github-protection.sh) | commit / merge |
| Build | Secrets in full history | gitleaks, TruffleHog | `secrets` job | any finding |
| Build | SAST | Semgrep (+ custom rules), CodeQL, ruff (bandit rules) | `semgrep` job, [codeql.yml](.github/workflows/codeql.yml), [.semgrep/](.semgrep/) | ERROR / severity ≥ 7 |
| Build | SCA | Trivy fs, pip-audit, npm audit, Dependabot, Snyk (optional) | `sca` job, [dependabot.yml](.github/dependabot.yml) | fixable HIGH/CRITICAL |
| Package | Minimal images, image scan, SBOM, signing, provenance | distroless, Trivy, Syft, Cosign (keyless), SLSA provenance | `image`, `publish` jobs | fixable HIGH/CRITICAL, unsigned |
| Infra | IaC and manifest scanning | Checkov, Trivy config, kube-linter, kubeconform, Kyverno CLI, promtool, `terraform validate` | `iac` job | any failed check |
| Test | Ephemeral staging + DAST | kind, Helm, OWASP ZAP baseline + API scan | `dast` job, [.zap/rules.tsv](.zap/rules.tsv) | FAIL rules |
| Deploy | GitOps + admission control | Argo CD, Kyverno (non-root, no `latest`, signed images only, allowed registries), Pod Security `restricted` | [deploy/argocd](deploy/argocd), [deploy/policies/kyverno](deploy/policies/kyverno) | admission denied |
| Secrets | Central secrets, per-service least privilege | HashiCorp Vault (KV v2, Kubernetes auth, Agent Injector) | [infra/terraform/vault](infra/terraform/vault) | no secret, no start |
| Operate | Runtime detection, metrics, logs, alerts | Falco, Prometheus, Grafana, Loki, Alloy | [infra/terraform/cluster](infra/terraform/cluster), [deploy/monitoring](deploy/monitoring) | alerts |
| Report | One view of every finding | SARIF → GitHub Security tab; optional DefectDojo | `report` job, [scripts/defectdojo_import.py](scripts/defectdojo_import.py) | n/a |

## Architecture

```mermaid
flowchart LR
  user([Customer]) -->|HTTP| fe[frontend<br/>nginx · non-root]
  subgraph ns[namespace secureshop-ENV · default-deny NetworkPolicies · PSS restricted]
    fe -->|/api/products| products[products<br/>FastAPI · distroless]
    fe -->|/api/orders| orders[orders<br/>Express · distroless]
    orders -->|reserve stock| products
    products --> db[(PostgreSQL)]
    orders --> db
  end
  vault[[Vault]] -.->|secret files via Agent| products & orders & db
  prom[Prometheus] -.->|/metrics| products & orders
  falco[Falco eBPF] -.->|syscalls| ns
  alloy[Alloy] -.->|pod logs| loki[(Loki)]
  prom & loki --> grafana[Grafana]
  argo[Argo CD] -->|sync from git| ns
  kyverno{{Kyverno}} -->|admit / deny| ns
```

## Pipeline

```mermaid
flowchart LR
  push([push / PR]) --> secrets[Secret scan<br/>gitleaks · TruffleHog]
  push --> tests[Lint + tests<br/>ruff · pytest · eslint · node:test]
  push --> sast[SAST<br/>Semgrep]
  push --> sca[SCA<br/>Trivy fs · pip-audit · npm audit]
  push --> iac[IaC + policies<br/>Checkov · Trivy · kube-linter<br/>kubeconform · Kyverno · promtool]
  push --> img[Build images ×3<br/>Trivy image · Syft SBOM]
  push --> codeql[CodeQL<br/>separate workflow]
  secrets & tests & sast & sca & iac & img --> gate{all green?}
  gate -->|no| stop[blocked:<br/>nothing is published]
  gate -->|yes| pub[Publish to GHCR<br/>Cosign keyless sign<br/>SBOM attestation · SLSA provenance]
  pub --> dast[Ephemeral staging in kind<br/>Kyverno verifies signatures<br/>policy smoke tests · ZAP baseline + API]
  dast -->|main only| envst[commit digests to env/staging]
  envst --> argo[Argo CD syncs staging]
  argo -->|promote.yml + approval| envprod[env/production]
  sast & sca & iac & img & dast & codeql -.->|SARIF| sec[GitHub Security tab<br/>DefectDojo]
```

Deploying means committing a digest: CI writes the signed image digests to
the `env/staging` branch, and Argo CD renders the chart from `main` with that
file layered on top. Production changes only through `promote.yml`, which
re-verifies the signatures and waits for a reviewer on the `production`
environment.

## Quick start: the app on Docker Compose

Requirements: Docker with Compose v2, `make`, `openssl`.

```bash
make up          # generates .secrets/, builds and starts http://127.0.0.1:8080
```

```bash
make test        # pytest against a throwaway PostgreSQL + node:test
```

```bash
make scan        # gitleaks, Semgrep, Trivy, Checkov, Kyverno tests (same versions as CI)
```

```bash
make zap         # OWASP ZAP baseline against the running app
```

## The full platform on kind (local)

Requirements: Docker, Terraform ≥ 1.9, `kubectl`. About 8 GB of RAM for the whole stack.

```bash
make cluster     # kind + Argo CD, Kyverno, Vault, kube-prometheus-stack, Loki, Alloy, Falco
```

| UI | URL | Login |
| --- | --- | --- |
| Argo CD | https://localhost:8443 | `admin` / `make argocd-password` |
| Grafana | http://localhost:3000 | `admin` / `make grafana-password` |
| Vault (dev mode) | http://localhost:8200 | `terraform -chdir=infra/terraform/cluster output -raw vault_root_token` |
| SecureShop staging | `kubectl -n secureshop-staging port-forward svc/frontend 8080:8080` | n/a |

Argo CD deploys whatever is on `env/staging`, so staging comes up after the
first green pipeline run on `main`. CI publishes to
`ghcr.io/atomic00725/secureshop/*`. Make those packages public, or add a pull secret
(`imagePullSecrets` in the chart values), so the cluster can pull them.

## Demo script

1. **The pipeline blocks vulnerable code.** The first pipeline run of this repo
   (linked in [findings](docs/findings.md#ci-runs)) is red: gitleaks finds the
   key, Semgrep and ruff find the SQL injection, Trivy and npm audit find
   lodash, Checkov and Trivy find the root containers. Nothing is published.
2. **Fix and deploy.** One commit per flaw, plus fixes for what the first run
   found on its own, turn every gate green. The images are then signed,
   verified by Kyverno in an ephemeral kind cluster, scanned by ZAP, and
   promoted to `env/staging`, which Argo CD syncs.
3. **Admission control.** `make demo-policies` starts from a compliant pod, which
   must be admitted. It then tries one unsafe change at a time: a `:latest`
   image, an unsigned SecureShop image, a foreign registry, root, privileged,
   host network, a writable root filesystem and no resource limits. Each must
   be refused by the control meant to catch it. That is Kyverno, except that Pod
   Security may refuse root, privileged and host-network pods first.
4. **Runtime detection.** `make demo-exec` opens a shell in `postgres-0`.
   Falco raises *Shell in SecureShop container* (CRITICAL). It appears on the
   **SecureShop / Security overview** Grafana dashboard (Falco alerts panel and
   annotation) and fires the `FalcoShellInSecureShopContainer` alert
   ([runbook](docs/runbooks.md#falco-shell-in-container)).

## Repository layout

```text
services/            products (Python), orders (Node.js), frontend (nginx + static UI)
.github/workflows/   ci.yml (pipeline), codeql.yml, scorecard.yml, promote.yml
deploy/helm/         Helm chart (hardened by default)
deploy/policies/     Kyverno policies + CLI tests
deploy/argocd/       Argo CD project + applications (app of apps)
deploy/monitoring/   Grafana dashboard, alert rules + promtool tests
infra/terraform/     cluster/ (kind + platform charts), vault/ (secrets, auth, roles)
docs/                threat model, security requirements, findings, runbooks, guardrails
scripts/             CI helpers, DefectDojo import, GitHub guardrails, Threat Dragon generator
```

## Design choices

- **kind instead of a cloud account:** free and reproducible, and CI runs the same
  stack in an ephemeral cluster. The Terraform layout keeps the cluster in its
  own module, so an EKS module can replace it without touching the rest.
- **Kyverno instead of OPA Gatekeeper:** policies are YAML plus CEL, there is
  native Cosign keyless verification, and a CLI with unit tests runs in CI.
- **Vault instead of Sealed Secrets:** no secret ciphertext in git, one role per
  service, short TTLs and an audit log. Secrets reach the apps as files, never
  as environment variables.
- **Semgrep and CodeQL together:** Semgrep is fast and carries project rules.
  CodeQL adds dataflow analysis. On the SQL injection here, the generic
  Semgrep packs missed it and the project rule caught it.
- **SARIF to the GitHub Security tab** is the default report, since it needs no
  extra infrastructure. `scripts/defectdojo_import.py` pushes the same reports to
  DefectDojo when the `DEFECTDOJO_URL` repository variable and the `DEFECTDOJO_TOKEN` secret are set.

## Further reading

- [Findings: what each tool caught and how it was fixed](docs/findings.md)
- [Threat model (STRIDE)](docs/threat-model.md) and [security requirements](docs/security-requirements.md)
- [Repository guardrails and signed commits](docs/branch-protection.md)
- [Alert runbooks](docs/runbooks.md)
- [Security policy](SECURITY.md)
