# Repository guardrails (Code stage)

Run `./scripts/setup-github-protection.sh` once as the repository owner. It
uses `gh api` and is idempotent. It applies:

| Setting | Value | Why |
| --- | --- | --- |
| Ruleset `protect-main` | PR required, approvals (`REVIEWERS`, default 0 for a solo maintainer), stale approvals dismissed, conversations resolved, squash-only | Nothing reaches `main` without the pipeline |
| Required status checks | All `ci.yml` scan and test jobs, the three image jobs, the DAST job, and CodeQL (strict: the branch must be up to date) | The gates in the pipeline actually gate |
| Code scanning rule | Block merge on CodeQL alerts ≥ high | SAST findings cannot be merged |
| Signed commits | Required on `main` | Commits can be traced to a verified key |
| Linear history, no force push, no deletion | On `main` | History is tamper-evident |
| Ruleset `protect-env-branches` | No force push or deletion on `env/**` | The GitOps branches are the deployment log |
| Secret scanning + push protection | Enabled | Known token formats are blocked before they land |
| Dependabot alerts + security updates | Enabled | Vulnerable dependencies get PRs automatically |
| Private vulnerability reporting | Enabled | See `SECURITY.md` |
| Default `GITHUB_TOKEN` permissions | Read-only | Each job asks for exactly what it needs |
| Environment `production` | Reviewer: the owner, protected branches only | `promote.yml` waits for a human |

## Signed commits

Signing with an SSH key is simplest (Git ≥ 2.34):

```bash
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
git config --global tag.gpgsign true
```

Then add the **same public key** on GitHub a second time, as a *Signing key*:
Settings → SSH and GPG keys → New SSH key → Key type: *Signing Key*. Your commits now
show **Verified**. Squash merges made in the GitHub UI are signed by GitHub.

To check locally:

```bash
echo "$(git config user.email) namespaces=\"git\" $(cat ~/.ssh/id_ed25519.pub)" >> ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers
git log --show-signature -1
```

## Pre-commit hooks

```bash
pipx install pre-commit   # or: pip install pre-commit
pre-commit install
pre-commit run --all-files
```

The hooks (`.pre-commit-config.yaml`) run gitleaks, ruff, eslint,
`terraform fmt` and the Kyverno policy tests before every commit. CI runs the
same checks again, so skipping the hooks does not skip the gates.
