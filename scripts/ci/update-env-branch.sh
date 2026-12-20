#!/usr/bin/env bash
# GitOps promotion: write the signed image digests for an environment to the
# env/<environment> branch. Argo CD renders the Helm chart from main with this
# file layered on top, so deploying == committing a digest.
set -euo pipefail
env_name=${1:?environment}
digests=${2:?directory with one file per service}
branch="env/${env_name}"

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

if git ls-remote --exit-code --heads origin "$branch" >/dev/null; then
  git fetch origin "$branch"
  git switch -C "$branch" "origin/$branch"
else
  git switch --orphan "$branch"
fi

mkdir -p "$env_name"
cat > "$env_name/images.yaml" <<YAML
# Written by .github/workflows/ci.yml -- do not edit by hand.
# source commit: ${GITHUB_SHA}  run: ${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}
images:
  products:
    digest: $(cat "$digests/products")
  orders:
    digest: $(cat "$digests/orders")
  frontend:
    digest: $(cat "$digests/frontend")
YAML

git add "$env_name/images.yaml"
if git diff --cached --quiet; then
  echo "No change for $env_name"; exit 0
fi
git commit -m "deploy(${env_name}): ${GITHUB_SHA::12}"
git push origin "HEAD:${branch}"
echo "Promoted ${GITHUB_SHA::12} to ${env_name}" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
