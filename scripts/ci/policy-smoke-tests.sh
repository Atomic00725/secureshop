#!/usr/bin/env bash
# Prove that admission control is enforcing, and for the right reason.
#
# Every test pod is a compliant baseline with exactly one unsafe change, and
# the denial must name the control that is meant to catch that change:
#   * In a namespace with Pod Security "restricted" (secureshop-staging), a root,
#     privileged or host-network pod may be refused by Pod Security or by Kyverno.
#   * In a namespace with only the Kyverno label (secureshop.io/policy=enforced),
#     Kyverno alone must refuse it. This proves the second layer works on its own.
# The baseline itself must be ADMITTED, so a cluster that refuses everything fails.
#
# Usage: policy-smoke-tests.sh <namespace>      (needs kubectl and yq v4)
set -uo pipefail
ns=${1:?usage: policy-smoke-tests.sh <namespace>}
failures=0

# A pod cannot be admitted before the namespace's default service account exists.
for _ in $(seq 1 60); do
  kubectl -n "$ns" get serviceaccount default >/dev/null 2>&1 && break
  sleep 1
done

pss=$(kubectl get namespace "$ns" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')
if [ "$pss" = restricted ]; then pod_security='PodSecurity|'; else pod_security=''; fi
echo "namespace $ns: Pod Security enforce=${pss:-none}, Kyverno label=$(kubectl get namespace "$ns" \
  -o jsonpath='{.metadata.labels.secureshop\.io/policy}')"

# Compliant with Pod Security "restricted" and with every SecureShop Kyverno policy.
baseline='
apiVersion: v1
kind: Pod
metadata: {name: smoke-baseline}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 70, runAsGroup: 70, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {memory: 32Mi}}'

render() { # render <name> <yq expression applied to the baseline>
  printf '%s\n' "$baseline" | yq ".metadata.name = \"smoke-$1\" | $2"
}

admit() { kubectl -n "$ns" apply --dry-run=server -f - 2>&1; }

one_line() { tr '\n' ' ' | cut -c1-300; }

expect_admitted() {
  local output
  if output=$(render baseline '.' | admit); then
    echo "ok: the compliant baseline pod is admitted"
  else
    echo "::error::the compliant baseline pod was DENIED, so the other results prove nothing: $(one_line <<<"$output")"
    failures=$((failures + 1))
  fi
}

expect_denied() { # expect_denied <name> <regex the denial must match> <yq expression>
  local name=$1 expected=$2 change=$3 output
  if output=$(render "$name" "$change" | admit); then
    echo "::error::policy gap: '$name' was ADMITTED"
    failures=$((failures + 1))
  elif ! grep -Eq "$expected" <<<"$output"; then
    echo "::error::'$name' was denied, but not by ${expected}: $(one_line <<<"$output")"
    failures=$((failures + 1))
  else
    echo "ok: '$name' denied by $(grep -Eo "$expected" <<<"$output" | head -n1)"
  fi
}

# The same pod as a Deployment: Kyverno's autogen rules must cover controllers too.
# shellcheck disable=SC2016 # $p is a yq variable, not a shell one
as_deployment='. as $p | {"apiVersion": "apps/v1", "kind": "Deployment",
  "metadata": {"name": $p.metadata.name},
  "spec": {"selector": {"matchLabels": {"app": "smoke"}},
           "template": {"metadata": {"labels": {"app": "smoke"}}, "spec": $p.spec}}}'

expect_admitted
expect_denied "latest-tag" 'require-pinned-images' \
  '.spec.containers[0].image = "postgres:latest"'
expect_denied "first-party-tag" 'require-pinned-images|verify-secureshop-image-signatures' \
  '.spec.containers[0].image = "ghcr.io/atomic00725/secureshop/products:latest"'
expect_denied "unsigned-first-party" 'verify-secureshop-image-signatures' \
  '.spec.securityContext.runAsUser = 65532 | .spec.securityContext.runAsGroup = 65532 |
   .spec.containers[0].image = "ghcr.io/atomic00725/secureshop/products@sha256:0000000000000000000000000000000000000000000000000000000000000000"'
expect_denied "untrusted-registry" 'restrict-image-registries' \
  ".spec.containers[0].image = \"docker.io/attacker/cryptominer:1.0\" | $as_deployment"
expect_denied "root" "${pod_security}require-run-as-non-root" \
  '.spec.securityContext.runAsNonRoot = false | .spec.securityContext.runAsUser = 0'
expect_denied "privileged" "${pod_security}restrict-privileges" \
  '.spec.containers[0].securityContext = {"privileged": true, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["ALL"]}}'
expect_denied "host-network" "${pod_security}disallow-host-access" \
  '.spec.hostNetwork = true'
expect_denied "writable-root-fs" 'require-readonly-root-filesystem' \
  '.spec.containers[0].securityContext.readOnlyRootFilesystem = false'
expect_denied "no-resource-limits" 'require-resource-limits' \
  'del(.spec.containers[0].resources)'

if [ "$failures" -gt 0 ]; then
  echo "$failures admission check(s) failed in namespace $ns"
  exit 1
fi
echo "All unsafe workloads were rejected by the expected control in namespace $ns."
