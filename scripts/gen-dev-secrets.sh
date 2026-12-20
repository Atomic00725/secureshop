#!/usr/bin/env bash
# Generate random local-development secrets for docker compose.
# The files are git-ignored and must never be committed.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .secrets
umask 022   # containers run as non-root users and must be able to read the files
gen() { [ -s ".secrets/$1" ] || { openssl rand -hex 24 > ".secrets/$1"; echo "created .secrets/$1"; }; }
gen db_password
gen payment_api_key
