COMPOSE := docker compose --env-file .env -f deploy/docker-compose.yml
OPA_IMAGE := openpolicyagent/opa:1.0.0

.PHONY: help check-uv install env up down logs ps test integration policy-test lint smoke migrate audit-demo audit-verify audit-test gateway-test gateway-demo approval-test approval-demo

help:            ## Show this help
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

check-uv:
	@command -v uv >/dev/null 2>&1 || { echo "uv is not installed. Run: curl -LsSf https://astral.sh/uv/install.sh | sh  then open a new terminal."; exit 1; }

install: check-uv ## Create the project's virtual environment (.venv) with all dependencies
	uv sync

env:             ## Create .env from the example (dev values only)
	@test -f .env || cp .env.example .env

up: env          ## Start the local stack (builds warden-core + tool-runner)
	$(COMPOSE) up -d --build
	@echo "Console http://localhost:8000/console | API /docs | Keycloak http://localhost:8080 | OPA :8181 | Jaeger http://localhost:16686 | Mailpit http://localhost:8025"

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

migrate: check-uv env ## Create/upgrade database tables (audit log) as the DB owner
	uv run --env-file .env alembic upgrade head

audit-demo: check-uv env ## Write 20 signed demo events to the audit log
	uv run --env-file .env warden audit demo --count 20

audit-verify: check-uv env ## Recompute the audit hash chain and check every signature
	uv run --env-file .env warden audit verify

audit-test: check-uv env ## M1 acceptance tests against the local Postgres (creates throwaway DBs)
	WARDEN_TEST_ADMIN_DB_URL=postgresql://warden:$${POSTGRES_PASSWORD:-change-me-dev}@localhost:5432/postgres \
	WARDEN_TEST_OPENBAO_ADDR=http://localhost:8200 \
	uv run --env-file .env pytest -q -m integration tests/integration/test_audit_log.py tests/integration/test_openbao_signer.py

gateway-test: check-uv env ## M2 acceptance tests (Postgres + OPA from the running stack)
	WARDEN_TEST_ADMIN_DB_URL=postgresql://warden:$${POSTGRES_PASSWORD:-change-me-dev}@localhost:5432/postgres \
	OPA_URL=http://localhost:8181 \
	uv run --env-file .env pytest -q -m integration tests/integration/test_gateway.py

gateway-demo: check-uv env ## M2 walkthrough: allow, deny, suspend, deny, reactivate
	uv run --env-file .env python scripts/gateway_demo.py

approval-test: check-uv env ## M3 acceptance tests: approvals, guardrails, console, no raw PII
	WARDEN_TEST_ADMIN_DB_URL=postgresql://warden:$${POSTGRES_PASSWORD:-change-me-dev}@localhost:5432/postgres \
	OPA_URL=http://localhost:8181 \
	uv run --env-file .env pytest -q -m integration tests/integration/test_approvals.py tests/integration/test_console.py

approval-demo: check-uv env ## M3 walkthrough: e-mail with customer data held until marko approves in the console
	uv run --env-file .env python scripts/approval_demo.py
