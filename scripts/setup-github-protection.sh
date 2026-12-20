#!/usr/bin/env bash
# Applies the repository guardrails described in docs/branch-protection.md.
# Run it yourself as a repository admin; it only calls the GitHub REST API:
#
#   ./scripts/setup-github-protection.sh                 # current repo
#   ./scripts/setup-github-protection.sh owner/repo      # explicit
#   REVIEWERS=1 ./scripts/setup-github-protection.sh     # once you have a co-maintainer
#
# Every call is idempotent: re-running updates the existing ruleset in place.
set -euo pipefail

repo=${1:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}
reviewers=${REVIEWERS:-0}   # a solo maintainer cannot approve their own PRs
code_owner_review=$([ "$reviewers" -gt 0 ] && echo true || echo false)
echo "Configuring $repo (required approvals: $reviewers)"

# Status checks a pull request into main must pass. They are the job names of
# ci.yml / codeql.yml as GitHub shows them on the PR.
checks=(
  "Secret scan (Gitleaks + TruffleHog)"
  "Lint + unit tests (products, Python)"
  "Lint + unit tests (orders, Node.js)"
  "SAST (Semgrep)"
  "SCA (Trivy fs, pip-audit, npm audit)"
  "IaC + policy scan (Checkov, Trivy, kube-linter, kubeconform, Kyverno)"
  "Image build + scan + SBOM (products)"
  "Image build + scan + SBOM (orders)"
  "Image build + scan + SBOM (frontend)"
  "Deploy to ephemeral staging (kind + Kyverno) + OWASP ZAP"
  "CodeQL (python)"
  "CodeQL (javascript-typescript)"
  "CodeQL (actions)"
)
status_checks=$(printf '%s\n' "${checks[@]}" | jq -R '{context: .}' | jq -s .)

main_ruleset=$(jq -n --argjson checks "$status_checks" --argjson reviewers "$reviewers" \
  --argjson cor "$code_owner_review" '{
  name: "protect-main",
  target: "branch",
  enforcement: "active",
  conditions: {ref_name: {include: ["~DEFAULT_BRANCH"], exclude: []}},
  bypass_actors: [],
  rules: [
    {type: "deletion"},
    {type: "non_fast_forward"},
    {type: "required_linear_history"},
    {type: "required_signatures"},
    {type: "pull_request", parameters: {
      required_approving_review_count: $reviewers,
      dismiss_stale_reviews_on_push: true,
      require_code_owner_review: $cor,
      require_last_push_approval: false,
      required_review_thread_resolution: true,
      allowed_merge_methods: ["squash"]}},
    {type: "required_status_checks", parameters: {
      strict_required_status_checks_policy: true,
      do_not_enforce_on_create: false,
      required_status_checks: $checks}},
    {type: "code_scanning", parameters: {code_scanning_tools: [
      {tool: "CodeQL", security_alerts_threshold: "high_or_higher", alerts_threshold: "errors"}]}}
  ]}')

# GitOps branches: history is the deployment log, so it must not be rewritten.
env_ruleset=$(jq -n '{
  name: "protect-env-branches",
  target: "branch",
  enforcement: "active",
  conditions: {ref_name: {include: ["refs/heads/env/**"], exclude: []}},
  bypass_actors: [],
  rules: [{type: "deletion"}, {type: "non_fast_forward"}]}')

upsert_ruleset() {
  local name=$1 body=$2 id
  id=$(gh api "repos/$repo/rulesets" --jq ".[] | select(.name == \"$name\") | .id" | head -n1)
  if [ -n "$id" ]; then
    gh api -X PUT "repos/$repo/rulesets/$id" --input - <<<"$body" >/dev/null
    echo "updated ruleset $name ($id)"
  else
    gh api -X POST "repos/$repo/rulesets" --input - <<<"$body" >/dev/null
    echo "created ruleset $name"
  fi
}
upsert_ruleset protect-main "$main_ruleset"
upsert_ruleset protect-env-branches "$env_ruleset"

# Repository settings: squash-only merges, secret scanning + push protection.
gh api -X PATCH "repos/$repo" --input - >/dev/null <<'JSON'
{
  "allow_merge_commit": false,
  "allow_rebase_merge": false,
  "allow_squash_merge": true,
  "delete_branch_on_merge": true,
  "security_and_analysis": {
    "secret_scanning": {"status": "enabled"},
    "secret_scanning_push_protection": {"status": "enabled"}
  }
}
JSON
echo "enabled secret scanning + push protection, squash-only merges"

gh api -X PUT "repos/$repo/vulnerability-alerts" >/dev/null && echo "enabled Dependabot alerts"
gh api -X PUT "repos/$repo/automated-security-fixes" >/dev/null && echo "enabled Dependabot security updates"
gh api -X PUT "repos/$repo/private-vulnerability-reporting" >/dev/null && echo "enabled private vulnerability reporting"

# GITHUB_TOKEN is read-only unless a workflow asks for more (ci.yml does, per job).
gh api -X PUT "repos/$repo/actions/permissions/workflow" \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false >/dev/null
echo "set default GITHUB_TOKEN permissions to read-only"

# Production deployments (promote.yml) wait for a human approval.
me=$(gh api user --jq .id)
gh api -X PUT "repos/$repo/environments/production" --input - >/dev/null <<JSON
{
  "wait_timer": 0,
  "prevent_self_review": false,
  "reviewers": [{"type": "User", "id": $me}],
  "deployment_branch_policy": {"protected_branches": true, "custom_branch_policies": false}
}
JSON
gh api -X PUT "repos/$repo/environments/staging" --input - >/dev/null <<'JSON'
{"deployment_branch_policy": {"protected_branches": true, "custom_branch_policies": false}}
JSON
echo "configured environments: staging, production (approval by you)"

cat <<'TXT'

Done. Two things the API cannot do for a personal account:
  1. Make the GHCR packages public (or keep them private and create a pull
     secret): github.com -> your profile -> Packages -> secureshop/<service>
     -> Package settings -> Change visibility.
  2. Sign your own commits: see docs/branch-protection.md#signed-commits.
TXT
