COMPOSE := docker compose --env-file .env -f deploy/docker-compose.yml
OPA_IMAGE := openpolicyagent/opa:1.0.0

.PHONY: help check-uv install env up down logs ps test integration policy-test lint smoke

help:            ## Show this help
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

check-uv:
	@command -v uv >/dev/null 2>&1 || { echo "uv is not installed. Run: curl -LsSf https://astral.sh/uv/install.sh | sh  then open a new terminal."; exit 1; }

install: check-uv ## Create the project's virtual environment (.venv) with all dependencies
	uv sync

env:             ## Create .env from the example (dev values only)
	@test -f .env || cp .env.example .env

up: env          ## Start the local stack
	$(COMPOSE) up -d
	@echo "Keycloak http://localhost:8080 | OPA :8181 | Jaeger http://localhost:16686 | Mailpit http://localhost:8025"

down:            ## Stop the stack (keeps data)
	$(COMPOSE) down

logs:            ## Follow logs
	$(COMPOSE) logs -f --tail=100

ps:              ## Show service status
	$(COMPOSE) ps

test: check-uv    ## Unit tests
	uv run pytest -q

integration: check-uv ## Policy scenarios against the running OPA
	uv run pytest -q -m integration

policy-test:     ## Rego unit tests (runs in the OPA container)
	docker run --rm -v "$(CURDIR)/policies:/policies:ro" $(OPA_IMAGE) test /policies/warden -v

lint: check-uv    ## Ruff + mypy
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy

smoke: check-uv env ## M0 acceptance checks against the running stack
	uv run --env-file .env python scripts/smoke_test.py
