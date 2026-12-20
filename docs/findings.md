# Findings: what each tool caught, and how it was fixed

The first commits of this repository deliberately contain four flaws (F-01 to
F-04), so every stage of the pipeline has something real to catch. Each flaw
was then fixed in its own commit, with a regression test or a policy that
keeps it fixed.

The evidence below comes from the first CI run ([CI runs](#ci-runs)) and from
local runs of the same tool versions the pipeline uses (`make scan`,
`make zap`). The before and after image scans used the same Trivy database.

## Summary

| ID | Planted flaw | Where | Caught by | Fix | Kept fixed by |
| --- | --- | --- | --- | --- | --- |
| F-01 | SQL injection in product search | `services/products/app/db.py` (`search`) | ruff S608, Semgrep custom rule, ZAP API scan (40018 High). **Not** CodeQL | [`ee7cc9c`][f01] | `test_search_is_not_injectable`, Semgrep rule, ZAP rule set to FAIL |
| F-02 | Hardcoded payment API key | `services/orders/src/config.js` | gitleaks (full history), Semgrep custom rule | [`09e6cb2`][f02] | No fallback (the service refuses to start), gitleaks pre-commit + CI, push protection |
| F-03 | Outdated dependency: lodash 4.17.11 (CVE-2019-10744, critical) | `services/orders/package.json` | npm audit, Trivy fs, Trivy image | [`62860d0`][f03] | Prototype-pollution regression tests, SCA gates, Dependabot |
| F-04 | Containers running as root on fat, mutable base images | `services/*/Dockerfile` | Semgrep `missing-user`, Checkov `CKV_DOCKER_2/3/7`, Trivy config `DS-0002`, Trivy image; Kyverno and Pod Security at admission | [`ac3fbca`][f04] | Distroless / non-root images, Kyverno `require-run-as-non-root`, PSS `restricted` |

The pipeline also found real problems that were **not** planted, including
two blind spots in the scanners themselves. See
[Scanner blind spots](#scanner-blind-spots) and [Other findings](#other-findings).

---

## F-01. SQL injection (products API)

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

Stacked queries worked too. psycopg 3 sends a query that has no parameters
over PostgreSQL's simple query protocol, which accepts several statements, so
`'; DROP TABLE products; --` dropped the table.

**Caught by:**

| Stage | Tool | Result |
| --- | --- | --- |
| Code (pre-commit + CI lint) | ruff `S608` (flake8-bandit) | `app/db.py:94`: *Possible SQL injection vector through string-based query construction*. Fails the `test-products` job |
| Build / SAST | Semgrep custom rule `secureshop-sql-built-from-strings` (ERROR) | `app/db.py:93`. Fails the `semgrep` job |
| Build / SAST | CodeQL `security-extended` (Python) | **Missed it**: 0 alerts. See [Scanner blind spots](#scanner-blind-spots) |
| Test / DAST | ZAP API scan, rule 40018 *SQL Injection* (High) | `GET /api/products/search?q='` in a local scan. The rule is set to FAIL in `.zap/rules.tsv` |

**Lesson.** Neither the registry rule packs (`p/default`, `p/owasp-top-ten`)
nor CodeQL flagged it. A project-specific Semgrep rule, a linter rule and DAST
did. Keep project rules next to the code, and do not rely on one SAST tool.

**Fix** ([`ee7cc9c`][f01]). The term is a bound parameter, and its `LIKE`
wildcards are escaped so a search for `%` is literal:

```python
def escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

pattern = f"%{escape_like(term)}%"
conn.execute("... WHERE name ILIKE %s OR description ILIKE %s ORDER BY id", (pattern, pattern))
```

`q` also rejects control characters now. ZAP's API scan sent a NUL byte,
PostgreSQL refused it, and the endpoint answered 500 instead of 422.

**Kept fixed by.**
- `test_search_is_not_injectable`, with four payloads: two tautologies,
  `UNION` and a stacked `DROP TABLE`. Against the old code all four fail, and
  the `DROP TABLE` case really drops the table.
- `test_search_treats_wildcards_literally`, `test_escape_like` and
  `test_search_rejects_control_characters`.
- The Semgrep rule and the ZAP FAIL rule.

## F-02. Hardcoded secret (orders API)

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
| Build | gitleaks over the **full git history** | `services/orders/src/config.js:35`. Fails the `secrets` job |
| Build / SAST | Semgrep custom rule `secureshop-hardcoded-payment-key` (ERROR) | `config.js:35` |
| Build | TruffleHog | Not reported (0 verified, 0 unverified). The key format belongs to no known provider, so TruffleHog has no detector for it. This is why gitleaks carries a custom rule |

**Fix** ([`09e6cb2`][f02]).
1. **Revoke first.** The key in this repo is made up, but with a real leak
   the first step is to revoke it at the provider. The live key exists only
   in Vault (`secureshop/<env>/payment`) and reaches the pod as a file written
   by the Vault Agent.
2. Remove the fallback. The service now refuses to start without
   `PAYMENT_API_KEY_FILE` (or `PAYMENT_API_KEY` for tests). A missing secret
   must be a loud failure, never a silent default.
3. History still contains the dead key, and rewriting public history does not
   un-leak it. `.gitleaksignore` suppresses exactly that one finding by
   fingerprint (commit + file + rule + line). Any *new* occurrence still fails.

**Kept fixed by.**
- Tests "refuses to start without a payment key" and "reads the payment key
  from PAYMENT_API_KEY_FILE".
- gitleaks in pre-commit and CI.
- GitHub push protection (`scripts/setup-github-protection.sh`).
- The Semgrep rule.

## F-03. Outdated dependency (lodash 4.17.11)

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

**Caught by** `npm audit`, Trivy fs, and Trivy image against the built image:

| Advisory | Severity | Fixed in |
| --- | --- | --- |
| CVE-2019-10744 prototype pollution in `defaultsDeep` | CRITICAL | 4.17.12 |
| CVE-2020-8203 prototype pollution in `zipObjectDeep` | HIGH | 4.17.19 |
| CVE-2021-23337 command injection via `template` | HIGH | 4.17.21 |
| CVE-2026-4800 code execution via `template` | HIGH | 4.18.0 |
| CVE-2020-28500 ReDoS in `toNumber`/`trim` | MEDIUM | 4.17.21 |
| CVE-2025-13465 prototype pollution in `unset`/`omit` | MEDIUM | 4.17.23 |

**Fix** ([`62860d0`][f03]). Upgrade to lodash **4.18.1**, and reject
`__proto__`, `constructor` and `prototype` keys in `options` before merging.
This is defence in depth: the next deep-merge bug will not be reachable either.
`npm audit` now reports 0 vulnerabilities.

**Kept fixed by.**
- Three tests "rejects prototype pollution payloads" (`constructor.prototype`,
  `__proto__`, nested `__proto__`). The request gets a 400 and `({}).isAdmin`
  stays `undefined`. They fail against the old code.
- The SCA gates and Dependabot.

## F-04. Root containers on fat base images

**Flaw.** `FROM python:3.13`, `FROM node:20` and `FROM nginx:latest`, with no
`USER`, no `HEALTHCHECK`, and `COPY . .` of the whole build context.

**Caught by:**

| Stage | Tool | Result |
| --- | --- | --- |
| Build / SAST | Semgrep `dockerfile.security.missing-user` (ERROR) | products, orders |
| Infra scan | Checkov | 7 failed: `CKV_DOCKER_3` (no user) ×3, `CKV_DOCKER_2` (no healthcheck) ×3, `CKV_DOCKER_7` (`latest` tag) |
| Infra scan | Trivy config | `DS-0002` (HIGH) ×3: *Specify at least 1 USER command with a non-root user* |
| Package | Trivy image | See the table below |
| Deploy | Kyverno `require-run-as-non-root` and Pod Security `restricted` | The pod is refused at admission even if CI were bypassed |

| Image | Size | HIGH+CRITICAL CVEs (fixable) | Runs as |
| --- | --- | --- | --- |
| products `python:3.13` | 1.69 GB | 363 (5) | root |
| orders `node:20` | 1.63 GB | 2,305 (1,743), including lodash | root |
| frontend `nginx:latest` | 241 MB | 73 (0) | root (master process) |

**Fix** ([`ac3fbca`][f04]). Multi-stage builds onto minimal, digest-pinned
bases. Each image has a non-root `USER` and a `HEALTHCHECK`, and copies only
what the runtime needs:

| Image | Base | Size | HIGH+CRITICAL CVEs (fixable) | Runs as |
| --- | --- | --- | --- | --- |
| products | `gcr.io/distroless/python3-debian13:nonroot` | 135 MB | 41 (0) | 65532 |
| orders | `gcr.io/distroless/nodejs22-debian13:nonroot` | 234 MB | 0 | 65532 |
| frontend | `nginx:1.30.9-alpine-slim` + `apk upgrade` | 32 MB | 0 (no CVEs of any severity) | 101 |

Sizes are uncompressed. After the fix, Checkov passes all 92 Dockerfile checks,
Trivy config reports nothing, and the Trivy image gate (fixable HIGH/CRITICAL)
passes for all three images. The 41 products CVEs are Debian packages without
a fix yet; the weekly scheduled run re-checks them.

The API images contain no shell and no package manager. A shell in an API pod
is therefore an incident, which is what the Falco rule *Shell Spawned in
SecureShop Workload* alerts on. The frontend and PostgreSQL images are
Alpine-based and do include `busybox`. The same rule covers every SecureShop
pod, and `make demo-exec` triggers it in `postgres-0`.

---

## Scanner blind spots

**CodeQL did not report F-01.** CodeQL `security-extended` reported 0 Python
alerts in the first run. The query is executed as
`with self._pool.connection() as conn: conn.execute(f"...")`. The connection
comes from `psycopg_pool`, which is most likely why CodeQL does not treat
`execute` as a SQL sink. ruff, the custom Semgrep rule and ZAP all caught it.
Test your scanners against planted flaws before you trust a clean result.

**An image scan only knows what the distribution tracks.** The first hardened
frontend used `nginxinc/nginx-unprivileged:1.29-alpine`. Trivy reported 77
fixable HIGH/CRITICAL CVEs, all in Alpine packages, so the gate would have
failed. It reported **no** nginx CVEs, although nginx.org lists 32 advisories
that affect that build (nginx 1.29.8). The newest tags of that image
(2026-10-19) lag behind nginx.org too:

| Image (nginx version) | nginx CVEs reported by Trivy | nginx.org advisories that affect it |
| --- | --- | --- |
| `nginxinc/nginx-unprivileged:1.29-alpine` (1.29.8) | 0 | 32 |
| `nginxinc/nginx-unprivileged:1.30-alpine` (1.30.6) | 6 | 16 |
| `nginxinc/nginx-unprivileged:1.31-alpine` (1.31.7) | 0 | 17 |
| `nginx:1.30.9-alpine-slim` (used now) | 0 | 0 |

These images install nginx from nginx.org's own package repository, but Trivy
matches the package against Alpine's security database. That database tracks
Alpine's *own* nginx package, which follows the 1.30 stable branch. A mainline
build is therefore invisible to the scanner, and a stable build is only as
current as Alpine's database. Advisory counts are from
[nginx.org/en/security_advisories.html](https://nginx.org/en/security_advisories.html)
on 2026-12-20.

The fix uses the official `nginx` image, which is rebuilt promptly, and the
stable branch, whose versions Alpine's database can compare. `apk upgrade`
covers the Alpine packages, and Dependabot bumps the digest. A clean scan
means "no vulnerabilities the database knows about", not "no known
vulnerabilities": watch the upstream advisories for the server you ship.

**The rate limit made ZAP report SQL injection.** Once nginx rate-limited the
API, the API scan reported SQL injection (40018) on the `offset` parameter.
During that scan nginx answered 551 requests with 429, and ZAP read the
difference between a normal page and a 429 page as a sign of injection.
Throttling the scan (one thread, 60 ms between requests) removed every 429 and
the false positive. Raising the limit for the scanner would have weakened the
control under test.

**A local ZAP scan runs fewer rules than CI.** The fourth CI run warned that the
frontend sent no `Cross-Origin-Embedder-Policy` (90004). A local scan of the
same frontend (the `make zap` command: same pinned image, same rule file)
reported 0 WARN. Rule 90004
is not in the image: `zap-baseline.py` installs the `pscanrulesBeta` add-on,
and updates the others, when the scan starts. CI can download them. The local
sandbox could not, and ZAP scanned without them: 62 passive rules reported
locally, 68 in CI. So pinning the ZAP image does not pin its rule set, and a
clean local scan is a lower bound. The CI scan is the gate. A reproducible scan
would need an image with the add-ons already installed.

## Other findings

These were not planted. The pipeline found them in code written for this project.

| Finding | Tool | Fix |
| --- | --- | --- |
| No `Content-Security-Policy` (10038), no anti-clickjacking header (10020), no `X-Content-Type-Options` (10021), `Server: nginx/1.31.11` version leak (10036) | ZAP baseline | Security headers with `always` in `nginx/default.conf`, `server_tokens off`, and only nginx's copy of each header. The four rules are set to FAIL ([`7d2d9df`][fe]) |
| The order form had no `method`, so a submit without JavaScript put the customer's email in the URL (10024) | ZAP baseline | `method="post"`. That surfaced 10202 (no anti-CSRF token), set to IGNORE with the reason: the API only parses `application/json` and uses no cookies, so a cross-site form post gets a 400 ([`7d2d9df`][fe]) |
| `proxy_set_header Host $host` forwarded a client-controlled Host header | Semgrep `request-host-used` | Removed. Upstreams get the fixed upstream name ([`7d2d9df`][fe]) |
| A NUL byte in `q` gave HTTP 500 (`DataError` from PostgreSQL) | ZAP API scan | `q` rejects control characters with a 422. Test `test_search_rejects_control_characters` ([`ee7cc9c`][f01]) |
| The order routes query the database with no rate limit | CodeQL `js/missing-rate-limiting` (fails the JavaScript analysis) | `express-rate-limit`: 120 requests/min per client IP on `/api/orders` ([`248fcaf`][or]); nginx `limit_req` at the edge: 20 r/s, burst 40 ([`7d2d9df`][fe]) |
| `X-Powered-By: Express` on every orders response | Semgrep custom rule (WARNING) | `app.disable('x-powered-by')` plus `helmet`. ZAP rule 10037 is FAIL, so it cannot come back ([`248fcaf`][or]) |
| 44 GitHub Actions referenced by mutable tags | Semgrep `github-actions-mutable-action-tag` | Pinned to commit SHAs, with the version in a comment ([`1b453ec`][ci]) |
| Dependabot without a cooldown (5 ecosystems) | Semgrep `dependabot-missing-cooldown` | 7-day cooldown for version updates; security updates are not delayed ([`1b453ec`][ci]) |
| The SBOM step failed for the frontend. Syft runs as the runner uid, and its image has no writable `/tmp` | First CI run | `TMPDIR` under the mounted work directory ([`1b453ec`][ci]) |
| pip-audit had never run in CI. Docker created `~/.cache` as root for Trivy's cache mount, so pip-audit (runner user) died with `PermissionError`. In the first run this was hidden behind the lodash failure | Second CI run | Create the cache directory before mounting it ([`585c160`][ci2]). pip-audit now audits 19 packages: no known vulnerabilities |
| The in-cluster admission test reported "`:latest` denied", but Pod Security had refused the test pod for an unrelated reason (no `allowPrivilegeEscalation: false`). Kyverno's `require-pinned-images` was never exercised in the cluster | Review of the third run's log | `policy-smoke-tests.sh` now derives every test pod from a compliant baseline with one unsafe change, and the denial must name the expected control. The baseline must be admitted. The tests also run in a namespace without Pod Security, where Kyverno alone must refuse root, privileged and host-network pods |
| `urlopen()` on the `DEFECTDOJO_URL` variable accepted `file://`, and plain HTTP to any host, which would expose the API token | Semgrep `dynamic-urllib-use-detected`, ruff S310 | https only, plain http only to localhost ([`df5200d`][sc]) |
| Duplicate `app.kubernetes.io/instance` key in every pod template of the Helm chart (Helm would refuse to install it) | kubeconform (`-strict`) | Pod template labels de-duplicated (found before the first commit) |
| Missing rollout strategy, PDB eviction policy and anti-affinity in the chart | kube-linter | Added to the chart (found before the first commit) |
| An alert on `increase(falco_events[5m]) > 0` never fires for the **first** shell in a pod: a new counter series starts at 1 | promtool unit tests | `(increase(c[5m]) > 0) or (c unless c offset 5m)` (found before the first commit) |
| The frontend sent COOP and CORP but no `Cross-Origin-Embedder-Policy`, so the page was not cross-origin isolated (90004) | ZAP baseline, fourth CI run (WARN) | `Cross-Origin-Embedder-Policy: require-corp`. Every subresource is same-origin, so nothing breaks, and Chromium reports `crossOriginIsolated = true`. 90004 is set to FAIL ([`ef556c3`][coep]) |

## CI runs

<!-- ci-runs:start -->
| Run | Commit | Result |
| --- | --- | --- |
| [CI](https://github.com/Atomic00725/secureshop/actions/runs/50616455723) and [CodeQL](https://github.com/Atomic00725/secureshop/actions/runs/50616455748), first run | `fc16384`, the vulnerable baseline | **Red.** Failed: `secrets` (F-02), `test-products` (F-01), `semgrep` (F-01, F-02, F-04), `sca` (F-03), `iac` (F-04), `image` products and orders (F-04, F-03), `image` frontend (the SBOM bug), CodeQL JavaScript (rate limiting). Publish, DAST and promotion were skipped: nothing was published |
| [CI](https://github.com/Atomic00725/secureshop/actions/runs/50620647683) and [CodeQL](https://github.com/Atomic00725/secureshop/actions/runs/50620647631), second run | `454c318`, the fix commits | CodeQL green in all three languages. CI green except `sca`: pip-audit crashed on a root-owned cache directory (a pipeline bug, fixed in `585c160`). Trivy fs and npm audit reported 0 vulnerabilities. Publish and DAST were skipped because `sca` failed |
| [CI](https://github.com/Atomic00725/secureshop/actions/runs/50621263549) and [CodeQL](https://github.com/Atomic00725/secureshop/actions/runs/50621263554), third run | `077c105` | **Green**, the first full pass. Every gate passed, and the images were published, signed (keyless) with an SBOM attestation and SLSA provenance, verified by Kyverno at admission in an ephemeral kind cluster, and scanned by ZAP (0 FAIL). Promotion to `env/staging` only runs on `main` |
| [CI](https://github.com/Atomic00725/secureshop/actions/runs/50622740580) and [CodeQL](https://github.com/Atomic00725/secureshop/actions/runs/50622740540), fourth run | `976e669`, the stricter admission tests | **Green.** In `secureshop-staging`, Pod Security refused the root, privileged and host-network pods, and Kyverno refused the other six. In `policy-smoke`, Kyverno alone refused all nine, each by the expected policy. The baseline pod was admitted in both. ZAP: 0 FAIL and one WARN (90004, fixed in `ef556c3`) |

Later runs: [all CI runs on this branch](https://github.com/Atomic00725/secureshop/actions/workflows/ci.yml?query=branch%3Aclaude%2Fbrave-hamilton-46ynn6).
<!-- ci-runs:end -->

[f01]: https://github.com/Atomic00725/secureshop/commit/ee7cc9c20607c945d4268244c2e3e7d7eaa281a0
[f02]: https://github.com/Atomic00725/secureshop/commit/09e6cb2fb03f792aa391d06a7f3fa0e7740424e1
[f03]: https://github.com/Atomic00725/secureshop/commit/62860d05a5246aa52f27e9f1a8fe271131c57162
[f04]: https://github.com/Atomic00725/secureshop/commit/ac3fbca31f0c186d58336ce87e3098226e47c939
[or]: https://github.com/Atomic00725/secureshop/commit/248fcaf72f735b179cf9e5f42e9d0fdfb968b48d
[fe]: https://github.com/Atomic00725/secureshop/commit/7d2d9df0481f2ab52ba2ead3186deb851706ddcc
[ci]: https://github.com/Atomic00725/secureshop/commit/1b453ecd2643f513d885aae14c63ccbb27eb88d3
[sc]: https://github.com/Atomic00725/secureshop/commit/df5200da30b83b3a1ebeff8c4d8708a07ac81362
[ci2]: https://github.com/Atomic00725/secureshop/commit/585c16064f9a0882bc6ff29d268fd40ca0b2a527
[coep]: https://github.com/Atomic00725/secureshop/commit/ef556c3ea4c0e264a7d67a24ad500e795871f3a1
