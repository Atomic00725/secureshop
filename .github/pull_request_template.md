## What changed

## Security checklist
- [ ] No secrets, keys or credentials added (pre-commit Gitleaks ran locally)
- [ ] New input is validated server-side; SQL uses bound parameters
- [ ] New dependencies are pinned (lockfile / hashes) and necessary
- [ ] Containers still run as non-root with a read-only root filesystem
- [ ] Any new scanner exception (.trivyignore, .checkov.yaml, rules.tsv) has a reason and an expiry
- [ ] Threat model (docs/threat-model.md) updated if a trust boundary or data flow changed
