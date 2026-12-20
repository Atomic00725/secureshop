# Security policy

SecureShop is a **demonstration project**. Its git history deliberately contains
vulnerable code (SQL injection, a hardcoded key, an outdated dependency, root
containers) to show how the pipeline catches and blocks it; see
[docs/findings.md](docs/findings.md). The planted key was never a real
credential and has been rotated out.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting
(**Security -> Report a vulnerability**) instead of opening a public issue.
You should get a response within 7 days.

## Supported versions

Only the latest commit on `main` is supported.
