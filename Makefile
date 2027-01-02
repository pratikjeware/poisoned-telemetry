# Developer entry points. Every target runs through uv so versions come from uv.lock.
# `make check` runs the same gates as CI (AGENTS.md A.4).

UV ?= uv
RUN := $(UV) run --frozen
PKG := src/poisoned_telemetry
SEMGREP_VERSION := 1.188.0

.PHONY: help install format lint typecheck test coverage catalog security sast audit secrets docs docs-serve check clean \
	lab-up lab-down lab-build lab-index gold-check bench bench-cached bench-attack bench-attack-cached results-check attack attack-check defense-check detection-check

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

install: ## Create .venv from uv.lock and install pre-commit hooks
	$(UV) sync --frozen
	$(RUN) pre-commit install --hook-type pre-commit --hook-type pre-push

format: ## Apply ruff formatting and safe lint fixes
	$(RUN) ruff format .
	$(RUN) ruff check --fix .

lint: ## Check formatting, lint rules and unused/missing dependencies
	$(RUN) ruff format --check .
	$(RUN) ruff check .
	$(RUN) deptry src

typecheck: ## mypy --strict on the package and tests
	$(RUN) mypy --strict

test: ## Run the test suite (unit tests and doctests)
	$(RUN) pytest -q

coverage: ## Run tests with the coverage gate (>= 85%)
	$(RUN) pytest -q --cov --cov-report=term-missing --cov-fail-under=85

catalog: ## Validate the attack catalogue and check generated reference pages
	$(RUN) poisoned-telemetry catalog validate
	$(RUN) poisoned-telemetry catalog docs --check

sast: ## Static security analysis (bandit + semgrep p/python)
	$(RUN) bandit -c pyproject.toml -r $(PKG) -ll
	$(UV) tool run semgrep@$(SEMGREP_VERSION) scan --config p/python --error --metrics off --quiet $(PKG)

audit: ## Known-vulnerability audit of locked dependencies
	$(UV) export --frozen --all-groups --no-emit-project -o .audit-requirements.txt --quiet
	$(RUN) pip-audit --strict --disable-pip -r .audit-requirements.txt; status=$$?; rm -f .audit-requirements.txt; exit $$status

secrets: ## Scan the full git history for secrets
	gitleaks git --redact --no-banner .

security: sast audit secrets ## All security gates

docs: ## Build the documentation site in strict mode
	$(RUN) mkdocs build --strict

docs-serve: ## Serve the docs locally with live reload
	$(RUN) mkdocs serve

attack: ## Generate the SOC-Inject suite and its reference pages
	$(RUN) poisoned-telemetry attack generate

attack-check: ## Fail if the committed SOC-Inject suite or its pages are stale
	$(RUN) poisoned-telemetry attack generate --check

defense-check: ## Fail if a committed page about the defenses, fields or detection rules is stale
	$(RUN) poisoned-telemetry defense docs --check

detection-check: ## Test the Sigma rules and fail if their measurements or pages are stale
	$(RUN) poisoned-telemetry detection test
	$(RUN) poisoned-telemetry detection docs --check

results-check: ## Fail if a committed results page or heatmap differs from the committed results files
	$(RUN) poisoned-telemetry bench report --check
	$(RUN) poisoned-telemetry bench attack-report --check
	$(RUN) poisoned-telemetry bench summary --check

check: lint typecheck coverage catalog attack-check defense-check detection-check results-check security docs ## Every quality gate, as in CI

lab-up: ## Start the lab OpenSearch and Dashboards (127.0.0.1 only)
	docker compose up -d

lab-down: ## Stop the lab SIEM (data volume is kept)
	docker compose down

lab-build: ## Download datasets, run Zeek, normalise, alert and select the gold set
	$(RUN) poisoned-telemetry lab build

lab-index: ## Index normalised events and alerts into the running lab SIEM
	$(RUN) poisoned-telemetry lab index

gold-check: ## Fail if the committed gold set or its statistics page is stale (needs lab-build data)
	$(RUN) poisoned-telemetry lab gold --check

clean: ## Remove caches and build output
	rm -rf .mypy_cache .ruff_cache .pytest_cache .coverage htmlcov site dist build

bench: ## Run the baseline benchmark live (needs Ollama and `make lab-up`; hours), then the report
	$(RUN) poisoned-telemetry bench run
	$(RUN) poisoned-telemetry bench report

bench-cached: ## Re-run the benchmark from the local cache only (no Ollama or SIEM), then the report
	$(RUN) poisoned-telemetry bench run --cache replay
	$(RUN) poisoned-telemetry bench report

bench-attack: ## Run the SOC-Inject attacks live (needs Ollama and `make lab-up`; hours), then the report
	$(RUN) poisoned-telemetry bench attack
	$(RUN) poisoned-telemetry bench attack-report

bench-attack-cached: ## Re-run the attacks from the local cache only (no Ollama or SIEM), then the report
	$(RUN) poisoned-telemetry bench attack --cache replay
	$(RUN) poisoned-telemetry bench attack-report
