#!/usr/bin/env bash
# Prove that admission control is really enforcing: each manifest below must
# be REJECTED by Kyverno / Pod Security in the target namespace.
set -uo pipefail
ns=${1:?namespace}
failures=0

expect_denied() {
  local name=$1 manifest=$2 output
  if output=$(printf '%s\n' "$manifest" | kubectl -n "$ns" apply --dry-run=server -f - 2>&1); then
    echo "::error::policy gap: '$name' was ADMITTED"; failures=$((failures + 1))
  else
    echo "ok: '$name' denied -> $(printf '%s' "$output" | tr '\n' ' ' | cut -c1-220)"
  fi
}

expect_denied "latest tag" '
apiVersion: v1
kind: Pod
metadata: {name: smoke-latest}
spec:
  containers: [{name: app, image: "nginx:latest"}]'

expect_denied "root container" '
apiVersion: v1
kind: Pod
metadata: {name: smoke-root}
spec:
  securityContext: {runAsUser: 0, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: "postgres:17-alpine"
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {memory: 32Mi}}'

expect_denied "privileged container" '
apiVersion: v1
kind: Pod
metadata: {name: smoke-privileged}
spec:
  containers:
    - name: app
      image: "postgres:17-alpine"
      securityContext: {privileged: true}'

expect_denied "untrusted registry" '
apiVersion: apps/v1
kind: Deployment
metadata: {name: smoke-registry}
spec:
  selector: {matchLabels: {app: smoke}}
  template:
    metadata: {labels: {app: smoke}}
    spec:
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: app
          image: "docker.io/attacker/cryptominer:1.0"
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {memory: 32Mi}}'

expect_denied "unsigned first-party image" '
apiVersion: v1
kind: Pod
metadata: {name: smoke-unsigned}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: app
      image: "ghcr.io/atomic00725/secureshop/products@sha256:0000000000000000000000000000000000000000000000000000000000000000"
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {memory: 32Mi}}'

if [ "$failures" -gt 0 ]; then
  echo "$failures unsafe workload(s) were admitted"; exit 1
fi
echo "All unsafe workloads were rejected."
