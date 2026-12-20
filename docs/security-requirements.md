# Security requirements

Each requirement is testable, and each has at least one control that enforces
it automatically. "Gate" means the pipeline fails, or the cluster refuses the
change, when the requirement is not met. Threat IDs refer to
[threat-model.md](threat-model.md).

| ID | Requirement | Control (enforced by) | Verification | Gate | Threats |
| --- | --- | --- | --- | --- | --- |
| SR-01 | The threat model MUST be reviewed when a review trigger in its §5 fires. | `docs/threat-model.md`, Threat Dragon model generated from it | PR template checkbox | review | all |
| SR-02 | Secrets MUST NOT appear in source, git history, images or environment variables. | gitleaks (pre-commit + full history in CI), TruffleHog (verified secrets), GitHub push protection; apps read `*_FILE` paths only | `secrets` job; `orders` test "refuses to start without a payment key" | CI | T03, T12 |
| SR-03 | Changes to `main` MUST go through a pull request with all required checks green and signed commits. | Repository ruleset (`scripts/setup-github-protection.sh`) | Ruleset API | GitHub | T17 |
| SR-04 | Source code MUST pass SAST with no ERROR-level Semgrep finding and no CodeQL alert with security-severity ≥ 7.0. | Semgrep (registry + custom rules in `.semgrep/`), CodeQL `security-extended` | `semgrep`, `codeql` jobs | CI | T01, T10 |
| SR-05 | Dependencies MUST NOT have known HIGH/CRITICAL vulnerabilities that have a fix available. | Trivy fs, pip-audit, npm audit (`--audit-level=high`), Dependabot, optional Snyk | `sca` job; weekly scheduled run | CI | T02, T07 |
| SR-06 | Builds MUST be reproducible from lockfiles: `pip --require-hashes`, `npm ci`, base images pinned by digest. | Dockerfiles, `requirements.txt` (hashed), `package-lock.json` | Image build fails on any hash mismatch | build | T06, T07 |
| SR-07 | Images MUST be minimal (distroless or unprivileged), run as a non-root `USER`, define a `HEALTHCHECK`, and have no fixable HIGH/CRITICAL CVE. | Multi-stage Dockerfiles; Trivy image; Checkov + Trivy config (DS002) | `image`, `iac` jobs | CI | T04, T07 |
| SR-08 | Every published image MUST have an SBOM (SPDX + CycloneDX) attached as a signed attestation. | Syft, `cosign attest --type spdxjson` | `publish` job verifies the attestation | CI | T07 |
| SR-09 | Every published image MUST be signed keyless by the CI workflow identity and carry SLSA build provenance. | Cosign (Fulcio + Rekor), `actions/attest-build-provenance` | `cosign verify` in `publish` and `promote.yml` | CI | T05 |
| SR-10 | The cluster MUST only run first-party images that are pinned by digest, signed by this repo's `ci.yml`, and from allowed registries. | Kyverno `verify-secureshop-image-signatures`, `require-pinned-images`, `restrict-image-registries` | `policy-smoke-tests.sh` (unsigned, `:latest`, foreign registry) | admission | T05 |
| SR-11 | Pods MUST run as non-root, without privilege escalation, with ALL capabilities dropped, a read-only root FS, seccomp `RuntimeDefault`, no host namespaces or hostPath, and with CPU and memory limits. | Kyverno ValidatingPolicies, Pod Security `restricted`, chart defaults; kube-linter + Checkov on the rendered chart | Kyverno CLI tests (`deploy/policies/tests`), smoke tests | admission + CI | T04, T15 |
| SR-12 | Network traffic MUST be denied by default; each allowed flow MUST be declared. | `networkpolicies.yaml` in the chart | Manifests reviewed; kube-linter | review | T09, T11 |
| SR-13 | Infrastructure code MUST pass Checkov, Trivy config, kube-linter, kubeconform and `terraform validate`. | `iac` job | `iac` job | CI | T04, T06 |
| SR-14 | Every build MUST pass an OWASP ZAP baseline scan and an API scan against an ephemeral deployment. Rules marked FAIL in `.zap/rules.tsv` block the release. | `dast` job (kind + Kyverno + Helm + ZAP) | ZAP reports, SARIF | CI | T01, T08 |
| SR-15 | All input MUST be validated, all SQL parameterized, and errors MUST NOT leak internals. | FastAPI/pydantic validation, psycopg parameters, Express central error handler | Unit tests, Semgrep, CodeQL, ZAP | CI | T01, T02, T10 |
| SR-16 | Every HTTP response MUST carry CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and `Permissions-Policy`, and MUST NOT reveal server versions. | nginx `default.conf`, helmet | ZAP rules 10020/10021/10036/10038 (FAIL) | CI | T08 |
| SR-17 | Deployments MUST only happen through git (GitOps); production changes MUST be approved by a human. | Argo CD (self-heal, prune), `promote.yml` with the `production` environment | Argo CD sync status, environment protection | GitOps | T16 |
| SR-18 | A shell, an unexpected outbound connection, or a write to a binary directory in a SecureShop pod MUST raise an alert within 5 minutes. | Falco custom rules, falcosidekick, PrometheusRule `secureshop-runtime-security` | promtool unit tests (`deploy/monitoring/tests`), `make demo-exec` | runtime | T14 |
| SR-19 | Application metrics and logs MUST be centralised, with a security dashboard and SLO alerts. | Prometheus, Loki (Alloy), Grafana dashboard, chart PrometheusRule | promtool `check rules` | CI | T09, T18 |
| SR-20 | All scanner findings MUST be collected in one place. | SARIF to the GitHub Security tab; optional DefectDojo import | `report` job | CI | all |
| SR-21 | CI MUST use least-privilege tokens, actions pinned to commit SHAs, and digest-pinned tool images, and MUST NOT expose secrets to forked PRs. | Per-job `permissions:`, pinned `uses:`, `env` image digests, no `pull_request_target` | actionlint, Checkov `github_actions`, CodeQL `actions`, Scorecard | CI | T06 |
| SR-22 | Logs and API responses MUST NOT contain secrets or full customer emails. | `orders` logs only order IDs and totals; emails are masked (`a***@example.com`) in responses; secrets only live in files | Unit test "creates an order..." asserts the masked email; code review | CI | T10 |
