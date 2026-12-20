# SecureShop - local developer and demo entry points.
# Scanner images are read from .github/workflows/ci.yml so local scans use
# exactly the versions (and digests) the pipeline uses.
SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

ci_image = $(shell sed -n 's/^  $(1): //p' .github/workflows/ci.yml)
GITLEAKS_IMAGE    := $(call ci_image,GITLEAKS_IMAGE)
SEMGREP_IMAGE     := $(call ci_image,SEMGREP_IMAGE)
TRIVY_IMAGE       := $(call ci_image,TRIVY_IMAGE)
CHECKOV_IMAGE     := $(call ci_image,CHECKOV_IMAGE)
KYVERNO_CLI_IMAGE := $(call ci_image,KYVERNO_CLI_IMAGE)
ZAP_IMAGE         := $(call ci_image,ZAP_IMAGE)
POSTGRES_IMAGE    := postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325

TF_CLUSTER := infra/terraform/cluster
TF_VAULT   := infra/terraform/vault
NS         ?= secureshop-staging
REPORTS    := reports/local

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

# ---------- local app (Docker Compose) ----------
.secrets/db_password:
	./scripts/gen-dev-secrets.sh

.PHONY: up
up: .secrets/db_password ## Build and start the app on http://127.0.0.1:8080
	docker compose up -d --build --wait

.PHONY: down
down: ## Stop the app and delete its database volume
	docker compose down -v

.PHONY: logs
logs: ## Follow the app logs
	docker compose logs -f

# ---------- tests ----------
.PHONY: test
test: test-products test-orders ## Run all tests

.PHONY: test-products
test-products: ## products: ruff + pytest against a throwaway PostgreSQL
	docker run -d --rm --name secureshop-testdb -p 127.0.0.1:55432:5432 \
	  -e POSTGRES_USER=secureshop -e POSTGRES_PASSWORD=test-only-password -e POSTGRES_DB=secureshop_test \
	  $(POSTGRES_IMAGE) >/dev/null
	until docker exec secureshop-testdb pg_isready -U secureshop -d secureshop_test >/dev/null 2>&1; do sleep 1; done
	cd services/products && python3 -m venv .venv \
	  && .venv/bin/pip install -q --require-hashes -r requirements.txt \
	  && .venv/bin/pip install -q -r requirements-dev.txt
	cd services/products && .venv/bin/ruff check . && .venv/bin/ruff format --check . \
	  && DB_PORT=55432 .venv/bin/pytest -q --cov=app --cov-fail-under=85 \
	  || { docker stop secureshop-testdb >/dev/null; exit 1; }
	docker stop secureshop-testdb >/dev/null

.PHONY: test-orders
test-orders: ## orders: eslint + node:test
	cd services/orders && npm ci --ignore-scripts --no-audit --no-fund && npm run lint && npm test

# ---------- security scans (same tools and versions as CI) ----------
.PHONY: scan
scan: scan-secrets scan-sast scan-deps scan-iac ## Run the CI scanners locally

.PHONY: scan-secrets
scan-secrets: ## gitleaks over the full git history
	docker run --rm -v "$$PWD:/repo" -w /repo $(GITLEAKS_IMAGE) git --redact --config .gitleaks.toml .

.PHONY: scan-sast
scan-sast: ## Semgrep: registry rules + the custom rules in .semgrep/
	docker run --rm -v "$$PWD:/src" -w /src $(SEMGREP_IMAGE) semgrep scan --metrics=off --error \
	  --config p/default --config p/owasp-top-ten --config p/dockerfile --config .semgrep --severity ERROR

.PHONY: scan-deps
scan-deps: ## Trivy over the lockfiles (known-vulnerable dependencies)
	docker run --rm -v "$$PWD:/src" -w /src $(TRIVY_IMAGE) fs --scanners vuln \
	  --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 services/

.PHONY: scan-iac
scan-iac: ## Checkov (Terraform, Dockerfiles, workflows) + Kyverno policy tests
	docker run --rm -v "$$PWD:/src" -w /src $(CHECKOV_IMAGE) --config-file .checkov.yaml -d .
	docker run --rm -v "$$PWD:/src" -w /src $(KYVERNO_CLI_IMAGE) test deploy/policies/tests

.PHONY: scan-images
scan-images: ## Build the images and scan them with Trivy
	docker compose build
	for svc in products orders frontend; do \
	  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock $(TRIVY_IMAGE) image \
	    --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 "secureshop/$$svc:dev" || exit 1; \
	done

.PHONY: zap
zap: ## OWASP ZAP baseline scan of the local app (run make up first)
	mkdir -p $(REPORTS) && chmod 777 $(REPORTS)
	docker run --rm --network host -v "$$PWD/.zap:/zap/wrk/conf:ro" -v "$$PWD/$(REPORTS):/zap/wrk" $(ZAP_IMAGE) \
	  zap-baseline.py -t http://127.0.0.1:8080 -c conf/rules.tsv -r zap-baseline.html -J zap-baseline.json -I

# ---------- local Kubernetes platform (kind + Terraform) ----------
.PHONY: cluster
cluster: ## kind + Argo CD, Kyverno, Vault, Prometheus/Grafana, Loki, Falco
	terraform -chdir=$(TF_CLUSTER) init -input=false
	terraform -chdir=$(TF_CLUSTER) apply -input=false -auto-approve
	$(MAKE) vault

.PHONY: vault
vault: ## Vault: KV secrets, Kubernetes auth, one role per service
	terraform -chdir=$(TF_VAULT) init -input=false
	VAULT_ADDR="$$(terraform -chdir=$(TF_CLUSTER) output -raw vault_addr)" \
	VAULT_TOKEN="$$(terraform -chdir=$(TF_CLUSTER) output -raw vault_root_token)" \
	  terraform -chdir=$(TF_VAULT) apply -input=false -auto-approve

.PHONY: cluster-down
cluster-down: ## Tear down Vault config, then the kind cluster
	VAULT_ADDR="$$(terraform -chdir=$(TF_CLUSTER) output -raw vault_addr)" \
	VAULT_TOKEN="$$(terraform -chdir=$(TF_CLUSTER) output -raw vault_root_token)" \
	  terraform -chdir=$(TF_VAULT) destroy -input=false -auto-approve || true
	terraform -chdir=$(TF_CLUSTER) destroy -input=false -auto-approve

.PHONY: argocd-password
argocd-password: ## Print the Argo CD admin password
	@kubectl -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d; echo

.PHONY: grafana-password
grafana-password: ## Print the Grafana admin password
	@terraform -chdir=$(TF_CLUSTER) output -raw grafana_admin_password; echo

.PHONY: status
status: ## Argo CD apps, SecureShop pods, recent policy denials
	kubectl -n argocd get applications
	kubectl -n $(NS) get pods -o wide
	kubectl get events -A --field-selector reason=PolicyViolation --sort-by=.lastTimestamp | tail -n 10 || true

# ---------- demo ----------
.PHONY: demo-policies
demo-policies: ## Try root / privileged / :latest / unsigned / foreign pods - each must be denied by the expected control
	./scripts/ci/policy-smoke-tests.sh $(NS)

.PHONY: demo-exec
demo-exec: ## Run a shell in postgres-0 - Falco raises a CRITICAL alert
	kubectl -n $(NS) exec postgres-0 -c postgres -- sh -c 'id; head -n1 /etc/os-release'
	@echo "Open Grafana -> 'SecureShop / Security overview' -> Falco alerts, or run:"
	@echo "  kubectl -n falco logs -l app.kubernetes.io/name=falco -c falco --tail=50 | grep 'Shell in SecureShop'"
