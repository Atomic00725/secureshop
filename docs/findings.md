# Findings: what each tool caught, and how it was fixed

The first commits of this repository deliberately contain four flaws, so
every stage of the pipeline has something real to catch. Each flaw was then
fixed in its own commit, with a regression test or a policy that keeps it fixed.

The evidence below comes from local runs of the same tool versions the
pipeline uses (`make scan`, `make zap`) and from the CI runs listed at the end.

## Summary

| # | Planted flaw | Where | Caught by | Fixed in | Kept fixed by |
| --- | --- | --- | --- | --- | --- |
| 1 | SQL injection in product search | `services/products/app/db.py` (`search`) | Semgrep custom rule, ruff S608, CodeQL, ZAP API scan (40018 High) | [fix commits](#ci-runs) | `test_search_is_not_injectable`, Semgrep rule, ZAP rule set to FAIL |
| 2 | Hardcoded payment API key | `services/orders/src/config.js` | gitleaks (full history), Semgrep custom rule | [fix commits](#ci-runs) | No fallback (the service refuses to start), gitleaks pre-commit + CI, push protection |
| 3 | Outdated dependency: lodash 4.17.11 (CVE-2019-10744, critical) | `services/orders/package.json` | npm audit, Trivy fs, Trivy image, Dependabot | [fix commits](#ci-runs) | Prototype-pollution regression test, SCA gates |
| 4 | Containers running as root on fat, mutable base images | `services/*/Dockerfile` | Semgrep `missing-user`, Checkov `CKV_DOCKER_2/3/7`, Trivy config `DS-0002`, Trivy image, Kyverno and Pod Security at admission | [fix commits](#ci-runs) | Distroless/unprivileged images, Kyverno `require-run-as-non-root`, PSS `restricted` |

The pipeline also found real problems that were **not** planted. They are
listed in [Other findings](#other-findings).

---

## 1. SQL injection (products API)

**Flaw.** `GET /api/products/search?q=` interpolated the search term into the SQL text:

```python
f"WHERE name ILIKE '%{term}%' OR description ILIKE '%{term}%' ORDER BY id"
```

**Exploit, reproduced locally.** A `UNION` payload returned the database user
and server version in place of product rows:

```text
GET /api/products/search?q=zz%' UNION SELECT 1, current_user, version(), '', 0, 0 --
→ [{"id": 1, "sku": "secureshop", "name": "PostgreSQL 17.12 on x86_64-pc-linux-musl ...", ...}]
```

**Caught by:**

| Stage | Tool | Result |
| --- | --- | --- |
| Code (local + CI lint) | ruff `S608` (flake8-bandit) | `Possible SQL injection vector through string-based query construction` (`db.py`) |
| Build / SAST | Semgrep custom rule `secureshop-sql-built-from-strings` (ERROR) | `services/products/app/db.py:93` blocks the build |
| Build / SAST | CodeQL `py/sql-injection` | Alert in the Security tab, gate on security-severity ≥ 7 |
| Test / DAST | ZAP API scan, rule 40018 *SQL Injection* (High) | `GET /api/products/search?q='`. The rule is set to FAIL in `.zap/rules.tsv` |

**Lesson.** The registry rule packs (`p/default`, `p/owasp-top-ten`) did **not**
flag it, because the psycopg 3 `conn.execute(f"...")` pattern is not in them.
The custom rule in `.semgrep/secureshop.yml` and the dataflow analysis in CodeQL did.
Keep project-specific rules next to the code.

**Fix.** Bound parameters, with `LIKE` wildcards escaped so a search for `%`
is literal:

```python
pattern = "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
conn.execute("... WHERE name ILIKE %s OR description ILIKE %s ORDER BY id", (pattern, pattern))
```

**Kept fixed by.** `test_search_is_not_injectable` (tautology and `UNION`
payloads return nothing), `test_search_treats_wildcards_literally`, the
Semgrep rule and the ZAP FAIL rule.

## 2. Hardcoded secret (orders API)

**Flaw.** A "temporary" fallback for local development:

```js
paymentApiKey: readSecret('PAYMENT_API_KEY', env) ?? 'ssp_live_7d3f9a1c5e8b2d4f6a0c9e1b3d5f7a92',
```

Anyone with read access to the repo, or to any image built from it, had a
working payment key.

**Caught by:**

| Stage | Tool | Result |
| --- | --- | --- |
| Code (pre-commit) | gitleaks hook with custom rule `secureshop-payment-api-key` | Refuses the commit on a machine with `pre-commit install` |
| Build | gitleaks over the **full git history** | `services/orders/src/config.js:35` fails the `secrets` job |
| Build / SAST | Semgrep custom rule `secureshop-hardcoded-payment-key` (ERROR) | `config.js:35` |
| Build | TruffleHog `--only-verified` | Not reported: the key format is not a known provider, so it cannot be verified. This is why gitleaks carries a custom rule |

**Fix.**
1. **Rotate first.** The leaked key is revoked. The new key exists only in Vault
   (`secureshop/<env>/payment`) and reaches the pod as a file written by the Vault Agent.
2. Remove the fallback. The service now refuses to start without
   `PAYMENT_API_KEY_FILE` (or `PAYMENT_API_KEY` for tests). A missing secret
   must be a loud failure, never a silent default.
3. History still contains the dead key, and rewriting public history does not
   un-leak it. `.gitleaksignore` suppresses exactly that one finding by
   fingerprint (commit + file + rule + line). Any *new* occurrence still fails.

**Kept fixed by.** Test `refuses to start without a payment key`; gitleaks in
pre-commit and CI; GitHub push protection; Semgrep rule.

## 3. Outdated dependency (lodash 4.17.11)

**Flaw.** `orders` merged client-supplied `options` with `_.defaultsDeep`
from lodash 4.17.11.

**Exploit, reproduced locally.** Prototype pollution through `constructor.prototype`:

```bash
curl -X POST localhost:8080/api/orders -H 'content-type: application/json' \
  -d '{"productId":1,"quantity":1,"email":"a@example.com","options":{"constructor":{"prototype":{"isAdmin":true}}}}'
```

This polluted `Object.prototype` for the whole process. The next metrics update
failed with `Added label "isAdmin" is not included in initial labelset` and
**crashed the service**: one request was enough for a denial of service.

**Caught by** (`npm audit`, Trivy fs, and Trivy image against the built image):

| Advisory | Severity | Fixed in |
| --- | --- | --- |
| CVE-2019-10744 prototype pollution in `defaultsDeep` | CRITICAL | 4.17.12 |
| CVE-2020-8203 prototype pollution in `zipObjectDeep` | HIGH | 4.17.19 |
| CVE-2021-23337 command injection via `template` | HIGH | 4.17.21 |
| CVE-2026-4800 code execution via `template` | HIGH | 4.18.0 |
| CVE-2020-28500 ReDoS in `toNumber`/`trim` | MEDIUM | 4.17.21 |
| CVE-2025-13465 prototype pollution in `unset`/`omit` | MEDIUM | 4.17.23 |

**Fix.** Upgrade to lodash **4.18.1**, and reject `__proto__`, `constructor`
and `prototype` keys in `options` before merging (defence in depth: the next
deep-merge bug will not be reachable either).

**Kept fixed by.** Test `rejects prototype pollution payloads` (the request
gets a 400 and `({}).isAdmin` stays `undefined`); SCA gates; Dependabot.

## 4. Root containers on fat base images

**Flaw.** `FROM python:3.13`, `FROM node:20` and `FROM nginx:latest`, with no
`USER`, no `HEALTHCHECK`, and `COPY . .` of the whole build context.

**Caught by:**

| Stage | Tool | Result |
| --- | --- | --- |
| Build / SAST | Semgrep `dockerfile.security.missing-user` (ERROR) | products, orders |
| Infra scan | Checkov | `CKV_DOCKER_3` (no user) ×3, `CKV_DOCKER_2` (no healthcheck) ×3, `CKV_DOCKER_7` (`latest` tag) |
| Infra scan | Trivy config | `DS-0002` (HIGH) ×3: *Specify at least 1 USER command with a non-root user* |
| Package | Trivy image | See the table below |
| Deploy | Kyverno `require-run-as-non-root` and Pod Security `restricted` | The pod is refused at admission even if CI were bypassed |

| Image | Size | HIGH+CRITICAL CVEs (fixable) | Runs as |
| --- | --- | --- | --- |
| products `python:3.13` | 1.69 GB | 363 (5) | root |
| orders `node:20` | 1.63 GB | 2,305 (1,743), including lodash | root |
| frontend `nginx:latest` | 241 MB | 73 (0) | root (master process) |

**Fix.** Multi-stage builds onto minimal, digest-pinned bases. Each has a
non-root `USER`, a `HEALTHCHECK`, and copies only what the runtime needs:

| Image | Base | Size | HIGH+CRITICAL CVEs | Runs as |
| --- | --- | --- | --- | --- |
| products | `gcr.io/distroless/python3-debian13:nonroot` | _see CI run_ | _see CI run_ | 65532 |
| orders | `gcr.io/distroless/nodejs22-debian13:nonroot` | _see CI run_ | _see CI run_ | 65532 |
| frontend | `nginxinc/nginx-unprivileged:1.29-alpine` | _see CI run_ | _see CI run_ | 101 |

The distroless images contain no shell and no package manager. Any shell
in a SecureShop API pod is therefore an incident, which is exactly what the
Falco rule *Shell Spawned in SecureShop Workload* alerts on.

---

## Other findings

These were not planted. The pipeline found them in code written for this project.

| Finding | Tool | Fix |
| --- | --- | --- |
| No `Content-Security-Policy` (10038), no anti-clickjacking header (10020), no `X-Content-Type-Options` (10021), `Server: nginx/1.31.11` version leak (10036) | ZAP baseline | Security headers with `always` in `nginx/default.conf`, `server_tokens off`; the four rules set to FAIL |
| `X-Powered-By: Express` on every orders response | Semgrep custom rule (WARNING) | `app.disable('x-powered-by')` plus `helmet`. ZAP rule 10037 is now FAIL so it cannot come back |
| `proxy_set_header Host $host` forwards a client-controlled Host header | Semgrep `nginx request-host-used` | Removed. Upstreams get the fixed upstream name |
| Duplicate `app.kubernetes.io/instance` key in every pod template of the Helm chart (Helm would refuse to install it) | kubeconform (`-strict`) | Pod template labels de-duplicated (found before the first commit) |
| Missing rollout strategy, PDB eviction policy and anti-affinity in the chart | kube-linter | Added to the chart (found before the first commit) |
| An alert on `increase(falco_events[5m]) > 0` never fires for the **first** shell in a pod: a new counter series starts at 1 | promtool unit tests | `(increase(c[5m]) > 0) or (c unless c offset 5m)` (found before the first commit) |

## CI runs

<!-- ci-runs:start -->
_The pipeline run links are added here after the runs complete._
<!-- ci-runs:end -->
