# Warden: trusted AI agents for the enterprise

**The model proposes. Policy decides. People own the rules.**

Warden is an open, vendor-neutral control layer for AI agents. It gives every agent:
- an **owner and identity**: no unregistered agent can act;
- **deterministic policy** on every tool call (Open Policy Agent): allow, deny, or require human approval;
- **human approval** for risky actions, bound to the exact parameters;
- a **signed, hash-chained audit log**, so any action can be reconstructed and tampering is detectable;
- a **kill switch** that blocks an agent everywhere within seconds;
- **portability**: runs on a laptop with Docker Compose and moves to Kubernetes on any cloud or on-prem.

> Status: **MVP feature-complete (M0–M5).** LangGraph agents, LiteLLM model gateway, kill switch, delegation chains, approvals, guardrails, console, compliance reports and metrics, on a tamper-evident audit log. Implementation follows `docs/BUILD_PLAN.md`.

![The ARCHITECTURE §10 demo, recorded from CI's full-stack job](docs/demo.gif)

*The demo as CI runs it on every push (`make e2e`), with real containers on a clean runner.*

## Quick start (about 10 minutes on a fresh Ubuntu machine)
You need Docker Engine with Compose v2 (the apt package, not the Snap), `make`, and
[uv](https://docs.astral.sh/uv/): `curl -LsSf https://astral.sh/uv/install.sh | sh`.

```bash
git clone https://github.com/dhanasekaranmariappan/warden && cd warden
make install                  # Python environment (.venv)
make up                       # the whole stack; first run downloads the images
make demo MODEL=scripted      # the 5-minute demo, no GPU needed
```
`make demo MODEL=scripted` stops when the e-mail is held: open http://localhost:8000/console,
log in as **marko** / `change-me-dev`, approve it, and watch the demo finish (the e-mail lands
in Mailpit, sara pulls the kill switch, a tampered audit row is detected).
With a GPU: `ollama pull qwen2.5:7b-instruct` and run `make demo`.
The presenter version is in [`docs/DEMO.md`](docs/DEMO.md).

| UI | URL | Log in |
|---|---|---|
| Console (approvals, agents, activity, audit, reports) | http://localhost:8000/console | marko (manager), sara (governance admin), olli (auditor), password `change-me-dev` |
| API docs | http://localhost:8000/docs | |
| Agents (task API) | http://localhost:8100/docs | |
| Jaeger (traces) | http://localhost:16686 | |
| Mailpit (sent e-mail) | http://localhost:8025 | |
| Keycloak | http://localhost:8080 | admin / `change-me-dev` |
| Grafana (optional: `make metrics-up`) | http://localhost:3000 | anonymous viewer |

## Commands
```bash
make up / make down / make ps / make logs
make test          # unit tests            make lint          # ruff + mypy
make policy-test   # Rego unit tests       make smoke         # infra checks: tokens, 16 policy scenarios, signing
make audit-test    # M1: 1,000 appends, tamper detection, 50 concurrent writers, fail-closed
make gateway-test  # M2: registry, fail-closed policy, exec tokens, one trace id end to end
make approval-test # M3: approvals, self-approval, tampered params, expiry, no raw PII
make agent-test    # M4: agents, prompt injection, kill switch < 5 s, delegation, model calls
make network-test  # M4: agent-runtime cannot reach Postgres, OPA, OpenBao or tool-runner
make demo          # ARCHITECTURE 10 end to end (MODEL=scripted: no GPU)
make e2e           # the same demo as a pass/fail test
make report        # M5: compliance report for the last 30 days (Markdown + PDF) in reports/
make audit-verify  # recompute the hash chain and check every signature
make metrics-up    # optional Prometheus + Grafana (about 0.5 GB more RAM)
```

Every push runs CI on GitHub: Rego tests, the 16 policy scenarios against a live OPA (the release
gate), lint, type checks, unit and integration tests (Postgres, OpenBao, OPA, no skips),
`pip-audit`, a Trivy image scan, and a **full-stack job on a clean runner** that brings the whole
stack up and runs the smoke test, the network-isolation test, the demo and the compliance report.
CodeQL and Dependabot cover the rest.

## Start here
| File | What it is |
|---|---|
| `docs/ARCHITECTURE.md` | Full architecture: components, flows, schemas, APIs, security, deployment |
| `docs/BUILD_PLAN.md` | Milestones M0–M5 with acceptance checks |
| `docs/DEMO.md` | The 5-minute demo, step by step, with what to say |
| `docs/decisions/` | Architecture decision records |
| `CLAUDE.md` | Rules and conventions for building this with Claude Code |
| `policies/warden/authz.rego` | Starter authorization policy |
| `policies/scenarios/` | 16 policy scenarios (input → expected decision) |


## Requirements
Ubuntu 22.04+ (or WSL2), Docker Engine + Compose v2 (apt package, not the Snap), `uv` (it installs Python 3.12 itself), about 8 GB of free RAM. Ollama and an NVIDIA GPU are optional: without them, use `MODEL=scripted`. gVisor is optional too (`docs/gvisor.md`).

On Linux, Ollama must listen beyond 127.0.0.1 so model-gateway can reach it from Docker, and the firewall should keep it off your LAN:

```
sudo systemctl edit ollama        # add the two lines below, save
#   [Service]
#   Environment="OLLAMA_HOST=0.0.0.0:11434"
sudo systemctl restart ollama
sudo ufw allow from 172.16.0.0/12 to any port 11434 proto tcp   # Docker networks only
sudo ufw deny 11434/tcp
```

## Licence
To be decided: Apache-2.0 (widest adoption) or AGPL-3.0 (protects an open-core business). Get legal advice before choosing.
