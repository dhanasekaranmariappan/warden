# CLAUDE.md: guidance for Claude Code in this repo

## What this project is
**Warden** is a vendor-neutral control layer for enterprise AI agents. Agents *propose* tool calls, OPA policy *decides*, humans approve risky actions, and everything lands in a signed, hash-chained audit log.

Read these before writing code:
1. `docs/ARCHITECTURE.md`: the source of truth for components, contracts, schemas and security rules.
2. `docs/BUILD_PLAN.md`: milestones and acceptance checks. Work milestone by milestone and don't skip ahead.

## Non-negotiable rules
1. **The LLM never makes the final decision.** Only OPA policy (and a human, for approvals) decides whether a tool runs. Never add code paths where model output directly triggers a side effect.
2. **Fail closed.** Any error, timeout or missing dependency in the decision path results in `deny`, and that deny is audited.
3. **The audit log is append-only.** Never write code that updates or deletes `audit_log` rows. Never weaken the DB grants or the trigger.
4. **No secrets or raw PII** in logs, span attributes, audit payloads, test snapshots or commits. Store hashes, entity types and counts instead.
5. **Agents only act through the Action Gateway.** agent-runtime must not import tool implementations or reach tool-runner, Postgres, OPA or OpenBao.
6. **Policy lives in `policies/` as Rego.** Business rules go there, not in Python `if` statements. Each policy change needs a test in `policies/warden/*_test.rego` and, where useful, a fixture in `policies/scenarios/`.
7. **Keep the laptop budget.** Target under 6 GB RAM for all containers, excluding Ollama. Don't add heavy services (Kafka, Elasticsearch, ClickHouse) without updating ARCHITECTURE §9 and asking first.
8. **Pin versions** of images and Python dependencies. Never use `latest`.

## Repo layout (create it in M0)
```
warden/
  CLAUDE.md
  README.md
  Makefile
  .env.example
  docs/                    ARCHITECTURE.md, BUILD_PLAN.md, decisions/ (ADRs)
  policies/
    warden/authz.rego      starter policy (tested)
    warden/authz_test.rego
    scenarios/*.json       input → expected_effect fixtures
  libs/warden_common/      settings, logging, otel, jcs hashing, auth helpers
  services/
    warden_core/           FastAPI: control API, action gateway, console (Jinja2 + HTMX)
      api/  services/  db/ (models, alembic)  guardrails/  console/  cli.py
    agent_runtime/         LangGraph agents + WardenToolClient
    tool_runner/           FastAPI tool implementations
    model_gateway/         LiteLLM config + audit callback
  deploy/
    docker-compose.yml
    keycloak/realm-warden.json
    openbao/init.sh
    otel/collector.yaml
  sample-data/             sample docs (+ .classification.yaml), customers seed SQL
  tests/
    unit/  integration/  e2e/
```

## Tech choices (don't change without an ADR in docs/decisions/)
Python 3.12 · FastAPI · Pydantic v2 · SQLAlchemy 2 + Alembic · psycopg 3 · httpx · LangGraph · LiteLLM · Presidio (later, see ADR 0001) · `rfc8785` (JCS) · OpenTelemetry SDK · pytest + testcontainers · ruff + mypy (strict in `libs/` and `warden_core/services/`) · uv for dependency management.

## Commands (keep the Makefile in sync)
```
make up            # start infra + services (docker compose)
make down
make test          # unit + integration
make policy-test   # opa test policies -v  (runs in the OPA container)
make e2e           # full demo scenario assertions
make demo          # scripted walkthrough of ARCHITECTURE §10
make lint          # ruff + mypy
```

## How to work
- Start each milestone by restating its acceptance checks, then write the tests first where practical.
- Keep handlers thin. Logic goes in `services/` and is unit-testable without HTTP.
- Each new audit `event_type` must be added to ARCHITECTURE §5.4.
- If you find the spec is wrong or missing something, fix `docs/ARCHITECTURE.md` in the same commit and explain why in the commit message.
- At the end of each milestone, run every acceptance check and report which pass. Don't mark a milestone done with failing checks.

## Local model notes
- Ollama runs on the host. From containers use `http://host.docker.internal:11434`.
- Default model: `qwen2.5:7b-instruct` (Q4, about 5 GB VRAM on the RTX 4050). Fallback: `llama3.2:3b`.
- Cloud models are optional, through model-gateway env vars. Tests must pass with no cloud key.
