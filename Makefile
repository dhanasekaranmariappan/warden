COMPOSE := docker compose --env-file .env -f deploy/docker-compose.yml
OPA_IMAGE := openpolicyagent/opa:1.0.0

MODEL ?= local
# gVisor if Docker has the runsc runtime, else the hardened runc config (ARCHITECTURE 3.4)
RUNSC := $(shell docker info --format '{{json .Runtimes}}' 2>/dev/null | grep -q '"runsc"' && echo runsc)

.PHONY: help check-uv install env up down logs ps test integration policy-test lint smoke migrate audit-demo audit-verify audit-test gateway-test gateway-demo approval-test approval-demo agent-test network-test demo e2e gvisor-check metrics-up report demo-gif

help:            ## Show this help
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

check-uv:
	@command -v uv >/dev/null 2>&1 || { echo "uv is not installed. Run: curl -LsSf https://astral.sh/uv/install.sh | sh  then open a new terminal."; exit 1; }

install: check-uv ## Create the project's virtual environment (.venv) with all dependencies
	uv sync

env:             ## Create .env from the example (dev values only)
	@test -f .env || cp .env.example .env

up: env gvisor-check ## Start the local stack (builds the warden-app image first)
	$(COMPOSE) build migrate
	TOOL_RUNNER_RUNTIME=$(or $(RUNSC),runc) $(COMPOSE) up -d
	@echo "Console http://localhost:8000/console | API /docs | Agents http://localhost:8100/docs | Keycloak http://localhost:8080 | Jaeger http://localhost:16686 | Mailpit http://localhost:8025"

gvisor-check:    ## Say whether tool-runner will run under gVisor
	@if [ -n "$(RUNSC)" ]; then echo "gVisor (runsc) found: tool-runner runs in a gVisor sandbox"; \
	else echo "WARNING: gVisor (runsc) is not installed; tool-runner uses the hardened runc config. See docs/gvisor.md"; fi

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

agent-test: check-uv env ## M4 acceptance tests: agents, kill switch, delegation, model calls
	WARDEN_TEST_ADMIN_DB_URL=postgresql://warden:$${POSTGRES_PASSWORD:-change-me-dev}@localhost:5432/postgres \
	WARDEN_TEST_OPENBAO_ADDR=http://localhost:8200 \
	OPA_URL=http://localhost:8181 \
	uv run --env-file .env pytest -q -m integration tests/integration/test_agents.py \
	  tests/integration/test_killswitch.py tests/integration/test_delegation.py tests/integration/test_model_calls.py

network-test:    ## M4: from inside agent-runtime, Postgres/OPA/OpenBao/tool-runner must be unreachable
	@# model-gateway (LiteLLM) needs a few seconds after `make up`; a refused connection
	@# then would look like a broken network rule. Wait up to 90 s for it to be ready.
	@for i in $$(seq 1 90); do curl -sf http://localhost:4000/health/readiness >/dev/null && exit 0; sleep 1; done; \
	  echo "model-gateway not ready after 90 s"; exit 1
	$(COMPOSE) exec -T agent-runtime python -m agent_runtime.netcheck

demo: check-uv env ## ARCHITECTURE 10 end to end (MODEL=local uses Ollama; MODEL=scripted needs no GPU)
	uv run --env-file .env python scripts/demo.py --model $(MODEL)

e2e: check-uv env ## The demo as a test: scripted model, auto-approve, fails on any deviation
	uv run --env-file .env python scripts/demo.py --model scripted --auto-approve

metrics-up:      ## Optional: Prometheus + Grafana (about 0.5 GB more RAM)
	$(COMPOSE) --profile metrics up -d prometheus grafana
	@echo "Grafana http://localhost:3000 (dashboard: Warden overview) | Prometheus http://localhost:9090"

report: check-uv env ## Compliance report for the last 30 days: reports/compliance-<date>.{md,pdf}
	mkdir -p reports
	uv run --env-file .env warden report --format md -o reports/compliance-$$(date +%F).md
	uv run --env-file .env warden report --format pdf -o reports/compliance-$$(date +%F).pdf

demo-gif:        ## Record docs/demo.gif of the demo (needs vhs: https://github.com/charmbracelet/vhs)
	@command -v vhs >/dev/null || { echo "Install vhs first: https://github.com/charmbracelet/vhs#installation"; exit 1; }
	vhs docs/demo.tape
