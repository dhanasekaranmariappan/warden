# Warden: trusted AI agents for the enterprise

**The model proposes. Policy decides. People own the rules.**

Warden is an open, vendor-neutral control layer for AI agents. It gives every agent:
- an **owner and identity**: no unregistered agent can act;
- **deterministic policy** on every tool call (Open Policy Agent): allow, deny, or require human approval;
- **human approval** for risky actions, bound to the exact parameters;
- a **signed, hash-chained audit log**, so any action can be reconstructed and tampering is detectable;
- a **kill switch** that blocks an agent everywhere within seconds;
- **portability**: runs on a laptop with Docker Compose and moves to Kubernetes on any cloud or on-prem.

> Status: **M4** (LangGraph agents, LiteLLM model gateway, kill switch, delegation chains, gVisor-ready tool-runner) on top of M3 (approvals, guardrails, console), M2 (registry, Action Gateway), M1 (tamper-evident audit log) and M0. Implementation follows `docs/BUILD_PLAN.md`.

## Quick start (Ubuntu, Docker, uv)
```bash
make install       # one-time: creates .venv with uv (install uv first: curl -LsSf https://astral.sh/uv/install.sh | sh)
make up            # Postgres, Keycloak, OPA, OpenBao, OTel Collector, Jaeger, Mailpit
make smoke         # M0 checks: user + agent tokens, 16 policy scenarios, Ed25519 signing
make policy-test   # Rego unit tests
make test          # Python unit tests
make migrate       # create the audit_log table, triggers and the warden_app role
make audit-test    # M1 checks: 1,000 appends, tamper detection, 50 concurrent writers, fail-closed
make audit-demo    # write 20 signed events, then:
make audit-verify  # recompute the hash chain and check every signature
make gateway-test  # M2 checks: registry, fail-closed policy, exec tokens, one trace id end to end
make gateway-demo  # allow, deny, suspend, deny, reactivate with real Keycloak tokens
make approval-test # M3 checks: approvals, self-approval, tampered params, expiry, no raw PII
make approval-demo # customer e-mail held until marko approves in the console
make agent-test    # M4 checks: agents, prompt injection, kill switch < 5 s, delegation, model calls
make network-test  # M4: agent-runtime cannot reach Postgres, OPA, OpenBao or tool-runner
make demo          # ARCHITECTURE 10 end to end; first: ollama pull qwen2.5:7b-instruct (or MODEL=scripted)
make e2e           # the same demo as a pass/fail test
```
UIs: Console http://localhost:8000/console · API http://localhost:8000/docs · Keycloak http://localhost:8080 · Jaeger http://localhost:16686 · Mailpit http://localhost:8025

Every push runs CI on GitHub: Rego tests, the 16 policy scenarios against a live OPA (the release gate), lint, type checks, unit tests and a Compose check. CodeQL and Dependabot cover security.

## Start here
| File | What it is |
|---|---|
| `docs/ARCHITECTURE.md` | Full architecture: components, flows, schemas, APIs, security, deployment |
| `docs/BUILD_PLAN.md` | Milestones M0–M5 with acceptance checks |
| `CLAUDE.md` | Rules and conventions for building this with Claude Code |
| `policies/warden/authz.rego` | Starter authorization policy |
| `policies/scenarios/` | 16 policy scenarios (input → expected decision) |


## Requirements
Ubuntu 22.04+ (or WSL2), Docker + Compose v2, Python 3.12, `uv`, Ollama, about 8 GB of free RAM. An NVIDIA GPU is optional and recommended for local models.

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
