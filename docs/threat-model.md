# SecureShop threat model

Method: STRIDE per element on the data-flow diagram below, reviewed at each
design change. An editable copy for [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/)
is in [`threat-model/secureshop.threat-dragon.json`](threat-model/secureshop.threat-dragon.json).
It is generated from [`scripts/gen_threat_dragon.py`](../scripts/gen_threat_dragon.py),
so the threats below and the Threat Dragon model stay in sync.

## 1. System in scope

| Element | What it is | Where |
| --- | --- | --- |
| Customer | Anonymous user with a browser | Internet |
| Frontend | nginx (unprivileged) that serves the SPA and is the only reverse proxy into the APIs | `services/frontend` |
| Products API | Python/FastAPI: catalogue, search, internal stock reservation | `services/products` |
| Orders API | Node.js/Express: order intake, payment authorisation (stub) | `services/orders` |
| PostgreSQL | Products and orders tables | StatefulSet `postgres` |
| Vault | KV v2 secrets plus Kubernetes auth; the Agent Injector writes secret files into pods | `infra/terraform/vault` |
| CI/CD | GitHub Actions, GHCR, Sigstore (Fulcio/Rekor), env branches | `.github/workflows` |
| Argo CD | Pulls the chart plus signed digests from git and applies them | `deploy/argocd` |
| Kyverno | Admission control: Pod hardening, image provenance | `deploy/policies/kyverno` |
| Falco, Prometheus, Loki, Grafana | Runtime detection, metrics, logs, dashboards | `infra/terraform/cluster` |

Assets, in priority order:
1. Integrity of what runs in the cluster, which depends on the supply chain.
2. The payment API key and the database credentials.
3. Customer emails in orders, which are PII.
4. Catalogue and stock integrity.
5. Service availability.

## 2. Data-flow diagram

```mermaid
flowchart LR
  subgraph internet[Internet - untrusted]
    customer([Customer browser])
  end
  subgraph cluster[Kubernetes cluster]
    subgraph app[Namespace secureshop-ENV - default-deny NetworkPolicies, PSS restricted]
      fe[Frontend<br/>nginx]
      prod[Products API<br/>FastAPI]
      ord[Orders API<br/>Express]
      db[(PostgreSQL)]
    end
    vault[[Vault<br/>KV v2 + K8s auth]]
    kyv{{Kyverno<br/>admission}}
    argo[Argo CD]
    falco[Falco eBPF]
  end
  subgraph supply[Supply chain]
    gh[GitHub repo + Actions]
    ghcr[(GHCR images,<br/>signatures, SBOMs)]
    sig[Sigstore<br/>Fulcio + Rekor]
  end
  pay[Payment provider]

  customer -- "HTTP(S) /, /api/*" --> fe
  fe -- "/api/products" --> prod
  fe -- "/api/orders" --> ord
  ord -- "POST /internal/products/:id/reserve" --> prod
  prod -- "SQL (parameterized)" --> db
  ord -- "SQL (parameterized)" --> db
  ord -- "API key" --> pay
  vault -. "secret files (Agent init)" .-> prod & ord & db
  gh -- "push signed images" --> ghcr
  gh -- "OIDC keyless signing" --> sig
  gh -- "digests to env/ENV" --> argo
  argo -- "apply" --> kyv
  kyv -- "verify signature" --> ghcr
  falco -. "syscalls" .-> app
```

Trust boundaries:
- **TB1** Internet → frontend. All input is untrusted.
- **TB2** Frontend → APIs. Only the two API prefixes are proxied; `/internal/*` is unreachable from outside.
- **TB3** APIs → database.
- **TB4** Workloads → Vault.
- **TB5** CI → registry → cluster, the supply chain.
- **TB6** Operators → cluster: the Argo CD UI, `kubectl`, `exec`.

## 3. Threats and mitigations (STRIDE)

Status: **M** = mitigated by a control enforced in CI or the cluster, **P** = partially mitigated, **A** = accepted residual risk.

| ID | Element | STRIDE | Threat | Mitigation (where) | Verified by | Status |
| --- | --- | --- | --- | --- | --- | --- |
| T01 | Products API | Tampering / Info disclosure | SQL injection through `GET /api/products/search?q=` dumps or alters the database | Parameterized query with escaped `LIKE` wildcards (`app/db.py`); custom Semgrep rule `secureshop-sql-built-from-strings`; CodeQL `py/sql-injection` | Regression test `test_search_is_not_injectable`; ZAP API scan rule 40018 (FAIL) | M |
| T02 | Orders API | Tampering / DoS | Prototype pollution via `options` (lodash `defaultsDeep`, CVE-2019-10744) crashes the process or alters behaviour | lodash ≥ 4.18.1; payload keys `__proto__`/`constructor`/`prototype` rejected; SCA gates (Trivy, npm audit, Dependabot) | Test `rejects prototype pollution payloads`; `npm audit --audit-level=high` | M |
| T03 | Orders API | Info disclosure / Spoofing | A hardcoded payment API key in source leaks through git and images, letting anyone charge as SecureShop | No default: the service refuses to start without `PAYMENT_API_KEY_FILE`; key lives in Vault; gitleaks + TruffleHog on full history; pre-commit gitleaks; GitHub push protection | Test `refuses to start without a payment key`; gitleaks job | M (key rotated) |
| T04 | All containers | Elevation of privilege | A compromised process running as root escapes or modifies the image | Distroless/unprivileged images, `USER` non-root, read-only root FS, all capabilities dropped, seccomp RuntimeDefault; Kyverno `require-run-as-non-root`, `restrict-privileges`; PSS `restricted` | Checkov, Trivy config (DS002), Kyverno CLI tests, cluster smoke tests | M |
| T05 | Supply chain | Tampering / Spoofing | An attacker pushes a malicious image or tag to GHCR, or a tag is moved | Deploy by digest only; keyless Cosign signature bound to `ci.yml` on this repo; Kyverno `verify-secureshop-image-signatures`, `require-pinned-images`, `restrict-image-registries` | Policy smoke test "unsigned first-party image" in the `dast` job | M |
| T06 | Supply chain | Tampering | Compromised third-party GitHub Action or scanner image | Actions pinned to commit SHAs; scanner images pinned by digest; least-privilege `permissions:` per job; Dependabot for `github-actions`; OpenSSF Scorecard | actionlint, Checkov `github_actions`, CodeQL `actions` | M |
| T07 | Supply chain | Tampering | Vulnerable dependency or base image shipped to production | Trivy fs + image, pip-audit, npm audit, Dependabot; build fails on fixable HIGH/CRITICAL; SBOM attested to every image | `sca` and `image` jobs; weekly scheduled re-scan | M |
| T08 | Frontend | Info disclosure / Tampering | Clickjacking, MIME sniffing, XSS impact, version disclosure | CSP, `X-Frame-Options DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `server_tokens off`; the SPA writes with `textContent` only | ZAP baseline rules 10020, 10021, 10036, 10038 set to FAIL | M |
| T09 | Frontend → APIs | DoS | Request floods or oversized bodies exhaust the APIs | nginx `limit_req` per client IP, 16 KB body limit; `express-rate-limit` on `/api/orders`; Express `json({limit: '10kb'})`; resource limits; PDBs; HPA-ready stateless APIs | ZAP, manual load test | P |
| T10 | Orders API | Info disclosure | Customer emails or stack traces leak through logs and errors | Emails masked in logs; central error handler returns generic messages; `x-powered-by` disabled; helmet | Unit tests on error responses; Semgrep rule | M |
| T11 | Products internal API | Spoofing / EoP | The outside world calls `/internal/products/:id/reserve` to drain stock | Not routed by nginx; NetworkPolicy allows only `orders` → `products:8000` | NetworkPolicy manifests, kube-linter | P (no mTLS; see R2) |
| T12 | PostgreSQL | Info disclosure | Credentials in env vars or manifests leak through `kubectl describe` or logs | Secrets only as files (`*_FILE`) rendered by the Vault Agent, mode 0440; no Secret objects in git; Vault audit log | Helm templates; Vault audit stream in Loki | M |
| T13 | Vault | Spoofing / EoP | One compromised service reads another service's secrets | One Vault role and policy per service, bound to its ServiceAccount and namespace; tokens TTL 10 min; SA token not automounted into app containers | `infra/terraform/vault/main.tf` | M |
| T14 | Cluster | Repudiation | An operator `exec`s into a pod and denies it | Falco rule "Shell Spawned in SecureShop Workload" (CRITICAL) → falcosidekick → Loki plus a Prometheus alert; Kubernetes audit logs (when enabled on the API server) | `make demo-exec`; alert unit tests (promtool) | M |
| T15 | Cluster | EoP | A workload uses host namespaces, privileged mode or hostPath to break out | Kyverno `disallow-host-access`, `restrict-privileges`; PSS restricted | Kyverno CLI tests, smoke test "privileged pod" | M |
| T16 | Argo CD / GitOps | Tampering | A direct `kubectl apply` drifts from git, or an unreviewed change reaches production | Argo CD self-heal and prune; production digests change only through `promote.yml` behind a GitHub Environment approval; protected `env/*` branches | Argo CD sync status; ruleset (`scripts/setup-github-protection.sh`) | M |
| T17 | Source repo | Spoofing / Tampering | Unreviewed or forged commits land on `main` | Ruleset: PR required, status checks required, signed commits, linear history, no force-push; CODEOWNERS | `docs/branch-protection.md` | P (applied by the owner) |
| T18 | Orders API | DoS | Abuse of order creation (enumeration, card testing) | Input validation; rate limiting at nginx and in the orders API (SR-23); alert `SecureShopOrderRejectionSpike` | `orders` test "rate-limits the public API per client", promtool rule check | P |

## 4. Residual risks (accepted for this project)

- **R1 Shared database role.** Both APIs use one PostgreSQL role. Next step: the Vault database secrets engine, with a short-lived role per service and table-level grants.
- **R2 No service-to-service authentication.** NetworkPolicies restrict who can connect, but calls are plain HTTP with no mTLS or JWT. Next step: a service mesh (Linkerd or Istio) or SPIFFE identities.
- **R3 Vault dev mode.** The local lab runs Vault in dev mode (in-memory, root token). Production needs HA Raft storage, auto-unseal and no root token.
- **R4 TLS termination.** The kind lab serves HTTP on localhost. A real deployment terminates TLS at an ingress with cert-manager and sets HSTS.
- **R5 Payment provider is a stub.** It has no real outbound call, so no egress allow-list to a provider IP range is needed yet.

## 5. Review triggers

Update this model, and run `python3 scripts/gen_threat_dragon.py`, when any of these happens:
- a new service, data store or external integration is added;
- a trust boundary changes, for example new ingress or new egress;
- a control in the table is removed or weakened;
- after any security incident or a CRITICAL finding in production.
