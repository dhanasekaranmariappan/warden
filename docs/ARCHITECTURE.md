# Warden: Architecture

> Working name. Warden is a vendor-neutral control layer for enterprise AI agents.
> **The model proposes. Policy decides. People own the rules.**

This document is the source of truth for what we build. Read it fully before you write code. If something here is unclear or wrong, update this file in the same change as the code.

---

## 1. Goals and non-goals

### Goals (MVP)
1. **Registry and ownership.** No agent runs unless it is registered with a named owner, a purpose, a risk level and an allow-list of tools.
2. **Deterministic enforcement.** Every tool call an agent wants to make is evaluated **outside the agent's code** by a policy engine (OPA). The result is `allow`, `deny` or `require_approval`. The LLM never makes the final decision.
3. **Human approval.** Risky actions wait for an authorised human. The approver is a different person from the requester.
4. **Evidence.** Every request, model call, decision, approval and tool execution is recorded in a **tamper-evident, signed, append-only audit log**. Any action can be reconstructed later.
5. **Fast stop.** One call suspends an agent everywhere: it can make no further tool calls, and its tokens and secrets are revoked.
6. **Delegation chains.** When agent A calls agent B on behalf of a user, the full chain is recorded and policy sees it.
7. **Portable.** Runs on one laptop (Docker Compose, Ubuntu, 16 GB RAM, RTX 4050 6 GB) using only open standards: OIDC, OPA/Rego, OpenTelemetry, OCI containers. The same design moves to Kubernetes later.

### Non-goals (MVP)
- Multi-tenant SaaS hosting, billing, or HA clustering.
- Training or fine-tuning models.
- Replacing SIEM, DLP or AI-security suites. Warden **emits** events to them.
- Production-grade guardrail ML. The MVP uses pattern recognisers and heuristics behind a pluggable interface (Presidio planned, ADR 0001).

---

## 2. System context

```mermaid
flowchart LR
  user([Business user]) -->|OIDC login| console[Console UI]
  approver([Approver / manager]) --> console
  admin([Governance admin]) --> console
  console --> core

  subgraph Warden
    core[warden-core<br/>Control API + Action Gateway]
    runtime[agent-runtime<br/>LangGraph agents]
    runner[tool-runner<br/>sandboxed tools]
    mgw[model-gateway<br/>LiteLLM]
  end

  runtime -->|propose action| core
  runtime -->|LLM calls| mgw
  core -->|decide| opa[(OPA)]
  core -->|execute approved| runner
  core -->|audit + sign| pg[(Postgres)]
  core -->|sign / secrets| bao[(OpenBao)]
  core -->|tokens| kc[(Keycloak)]
  mgw --> ollama[(Ollama, local)]
  mgw -.optional.-> cloud[(Claude / other cloud APIs)]
  runner --> mail[(Mailpit)]
  runner --> files[(Sample files / DB)]
  core & runtime & runner & mgw -->|OTLP| otel[OTel Collector] --> jaeger[(Jaeger)]
```

### Trust boundaries
| Zone | Contains | Trust |
|---|---|---|
| **Control zone** | warden-core, OPA, Postgres, OpenBao, Keycloak | Trusted. Agents can't reach Postgres, OpenBao or OPA directly. |
| **Agent zone** | agent-runtime, model-gateway | Untrusted. Assume prompt injection and compromise. |
| **Execution zone** | tool-runner | Untrusted. No network except allow-listed targets. Accepts calls only from warden-core. |

Enforce these zones with **separate Docker networks** (section 9). The agent zone's only path to any side effect is warden-core's Action Gateway.

---

## 3. Components

### 3.1 warden-core (Python 3.12, FastAPI)
One deployable with two routers. They can be split later.

**Control API** (`/v1/admin/*`, `/v1/agents/*`, `/v1/approvals/*`, `/v1/audit/*`, `/v1/reports/*`)
- Agent registry CRUD, with state machine `draft → active → suspended → retired`.
- Approvals inbox: list, approve and reject.
- Audit query, chain verification and trace lookup.
- Compliance report generation (Markdown, then PDF).
- Kill switch: `POST /v1/agents/{id}/suspend`.

**Action Gateway** (`/v1/actions/*`): the Policy Enforcement Point (PEP)
1. Authenticate the caller: the agent's client-credentials token, plus the delegated user's token or the `act` chain.
2. Load the agent from the registry. If the agent isn't `active`, **deny** without calling OPA.
3. Validate the proposed action against the tool's JSON Schema (from the tool catalogue).
4. Run guardrails (PII detection, injection heuristics, data classification) and attach the findings.
5. Build the policy input (section 5.2) and query OPA (the Policy Decision Point).
6. On `deny`: audit it and return 403 with the reasons. On `require_approval`: create a `pending_action`, audit it and return 202 with an `approval_id`. On `allow`: dispatch to tool-runner, audit the request and the result, and return 200.
7. Every step is an OpenTelemetry span under one `trace_id`, and each step's audit entry stores that `trace_id`.

**Fail closed.** If OPA, Postgres, OpenBao or the guardrails are unavailable or time out, the answer is `deny`. Never execute without a recorded decision.

### 3.2 agent-runtime (Python, LangGraph)
- Hosts the demo agents (section 10). Each has its own Keycloak client (its identity).
- Agents **never call tools directly**. The only tool implementation available to them is `WardenToolClient`, which POSTs to `/v1/actions/propose` and returns the result, the denial or the pending status to the graph.
- On `202 pending`, the graph pauses (LangGraph interrupt/checkpoint) and resumes when the approval webhook fires or when it polls `/v1/actions/{id}`.
- All LLM calls go through model-gateway, never directly to a provider.

**As built in M4.** `services/agent_runtime/`: a FastAPI service (`POST /v1/tasks`, `GET /v1/tasks/{id}`, port 8100) that runs each task as one LangGraph thread: `model → act → (wait) → model`. `act` proposes every tool call through `WardenToolClient`; a 202 sends the graph to `wait`, which calls LangGraph `interrupt()`. The runner polls `GET /v1/actions/{id}` with the agent's own token and resumes the graph with `Command(resume=…)` once a human decided (or the action expired). `act` and `wait` are separate nodes so a resume never proposes the same action twice. The model loop is capped at 8 turns. The user's token is forwarded, not trusted: the gateway validates it on every proposal. Agents send W3C `traceparent`, and warden-core joins that trace, so the agent task, the gateway's decisions and the execution share one trace id (trace ids correlate; they prove nothing). A unit test fails if `agent_runtime` imports `warden_core`, `tool_runner` or any database driver. Tests use a scripted model (`ScriptedChatModel`, `DemoChatModel`); `make demo MODEL=scripted` uses the latter when no GPU is available.

### 3.3 model-gateway (LiteLLM proxy)
- One OpenAI-compatible endpoint. It routes to Ollama locally (default `qwen2.5:7b-instruct`, Q4, about 5 GB VRAM) or to cloud APIs (for example Claude) when a key is set.
- A LiteLLM callback sends **metadata** (model, token counts, latency, prompt SHA-256, agent id, trace id) to warden-core's `/v1/audit/model-calls`. By default it stores hashes, not full prompts. Full prompt capture is an opt-in setting per agent.

**As built in M4.** `services/model_gateway/config.yaml` (models `local` = Ollama `qwen2.5:7b-instruct`, `local-small` = `llama3.2:3b`, `cloud` = Anthropic, only with a key) and `warden_callback.py`, mounted side by side into the pinned LiteLLM image. Agents pass `metadata.warden_agent_id` and `metadata.warden_trace_id` in the request body. The callback posts to `/v1/audit/model-calls` with the `X-Warden-Model-Gateway-Key` shared secret; the endpoint's schema forbids unknown fields, so no prompt or completion text can reach the audit log. The model-gateway sits in the untrusted zone, so the reported agent id is stored as `reported_agent_id` with `agent_registered`, and the row's `agent_id` is set only for a registered agent. Sending is best effort and never blocks a model call; tool calls are gated by the gateway regardless. Per-agent prompt capture is not built yet.

### 3.4 tool-runner (Python, FastAPI)
- Runs the tool implementations: `send_email` (to Mailpit), `read_file` (from a sample-docs volume), `query_customers` (read-only SQL on a sample DB), `http_get` (allow-listed domains only).
- Accepts calls **only** from warden-core, using mTLS or a short-lived signed token minted per execution with `action_id`, `tool` and `exp` ≤ 60 s.
- Container hardening: read-only root filesystem, a non-root user, `cap_drop: [ALL]`, `no-new-privileges`, memory and CPU limits, and an internal network with an egress allow-list.
- Milestone 4 adds the **gVisor** runtime (`runtime: runsc`). Later, Firecracker micro-VMs per execution. As built: `make up` sets `TOOL_RUNNER_RUNTIME=runsc` when `docker info` lists that runtime and otherwise prints a warning and keeps the hardened runc config (`docs/gvisor.md`).

### 3.5 Console UI
- Server-rendered with FastAPI, Jinja2 and HTMX, served by warden-core at `/console`. No separate JS build.
- Pages: Agents (registry and kill switch), Approvals inbox, Activity (live feed), Trace view (one request end to end, with a link to Jaeger), Audit verify, Reports.
- OIDC login through Keycloak, Authorization Code + PKCE.

### 3.6 Infrastructure (all open source)
| Service | Image | Purpose |
|---|---|---|
| Keycloak | `quay.io/keycloak/keycloak` (dev mode, realm import) | OIDC identity for users and agents |
| OPA | `openpolicyagent/opa` | Policy Decision Point, loads `policies/` as a bundle |
| OpenBao | `openbao/openbao` (dev mode) | Transit engine for Ed25519 audit signing; KV for tool secrets. Dev mode is in-memory, so `deploy/openbao/init.sh` backs the signing key up to the `openbao-keys` volume and restores it on start; otherwise every restart would make audit rows already in Postgres unverifiable. Dev only: production uses persistent storage with auto-unseal. |
| Postgres 16 | `postgres:16` | Registry, approvals, audit log |
| OTel Collector | `otel/opentelemetry-collector-contrib` | Receives OTLP and exports to Jaeger |
| Jaeger | `jaegertracing/all-in-one` | Trace UI |
| Mailpit | `axllent/mailpit` | Fake SMTP server and inbox for the demo |
| Ollama | Host install (uses the GPU) | Local LLM |

Pin image versions in `docker-compose.yml`. Don't use `latest`.

---

## 4. Key flows

### 4.1 Allowed action
```mermaid
sequenceDiagram
  participant U as User
  participant A as agent-runtime
  participant G as Action Gateway
  participant P as OPA
  participant T as tool-runner
  participant L as Audit log
  U->>A: "Summarise doc X" (user token)
  A->>G: propose read_file(path=X) + agent token + user token
  G->>G: registry check, schema check, guardrails
  G->>P: decision(input)
  P-->>G: allow (reasons, policy_version)
  G->>L: append REQUEST + DECISION
  G->>T: execute (signed exec token)
  T-->>G: result
  G->>L: append EXECUTION
  G-->>A: 200 result
```

### 4.2 Approval required
1. The agent proposes `send_email` with an attachment classified `personal`. OPA returns `require_approval` with the reason `personal data leaving organisation`.
2. The gateway stores a `pending_action` holding the exact parameters and their SHA-256, audits it, and returns 202.
3. A manager approves in the Console. The gateway checks that the approver holds the required role, that the approver isn't the requester, and that the **parameter hash hasn't changed**. Then it re-queries OPA with `approval` present in the input.
4. On allow, it executes and audits APPROVAL, DECISION and EXECUTION. The agent resumes.
5. Pending actions expire after a configurable TTL (default 30 min). Expired means denied.

### 4.3 Kill switch
`POST /v1/agents/{id}/suspend` does all of the following:
1. Sets the registry status to `suspended`. The gateway denies before calling OPA.
2. Revokes the agent's Keycloak sessions and disables its client.
3. Revokes the agent's OpenBao leases.
4. Expires the agent's pending actions.
5. Audits `AGENT_SUSPENDED` with the actor and reason.

**Target:** the agent is blocked within 5 seconds, measured in a test.

**As built in M4** (`services/warden_core/services/killswitch.py`, `POST /v1/agents/{id}/suspend`, also used by the admin transition endpoint and the console).
- Step 1 happens first and alone blocks the agent: the gateway denies on registry status before calling OPA. Steps 2 to 4 are best effort. If Keycloak or OpenBao is down the agent is still blocked, and the failure is recorded for a human to follow up.
- Keycloak: warden-core's `warden-core-admin` service account (realm-management `manage-clients`, `manage-users`) sets the client's `enabled` to false and logs out its service-account user. A token the agent already holds stays valid until it expires (5 min), but the gateway denies it.
- OpenBao: each agent has a token role named after its Keycloak client (`deploy/openbao/init.sh`). Secrets issued for an agent are tokens from that role, and `sys/leases/revoke-prefix/auth/token/create/<client id>` revokes all of them. In the MVP agents hold no OpenBao secrets yet, so this step has nothing to revoke until tools get per-agent credentials.
- Pending actions of the agent are expired (`APPROVAL_EXPIRED`, note "agent suspended"). A task waiting on one resumes with a denial.
- `AGENT_CREDENTIALS_REVOKED` records `blocked_after_ms` and the outcome of each step.
- Reactivation re-enables the Keycloak client first. If that fails, the agent stays suspended (502).
- Measured in `test_suspend_to_block_is_under_five_seconds_even_with_a_hanging_keycloak`: about 0.2 s while Keycloak takes 3 s to answer.

### 4.4 Delegation chain (agent → agent)
- Agent B is called by agent A on behalf of user U. B's proposal carries `chain = [U, A, B]`, built from the OAuth `act` claim (RFC 8693 token exchange in Keycloak), or in the MVP from a signed `X-Warden-Chain` header that warden-core verifies.
- Policy can require that **every** agent in the chain is active and allowed to use the tool, and caps the chain depth (default 3).

**As built in M4** (`services/warden_core/services/delegation.py`).
1. Agent A calls `POST /v1/delegations {to_agent: B}` with its own token and U's token, plus its own `X-Warden-Chain` if A was itself delegated to. warden-core checks that A and B are registered and active, audits `DELEGATION_GRANTED`, and returns a chain token. The token is HS256-signed with `CHAIN_SECRET` and lives at most 5 minutes. It carries `sub` (U), `to` (B) and `chain` (`[user U, agent A, …]`, ids only).
2. B sends it as `X-Warden-Chain` on its proposals. The gateway checks the signature, the expiry, that B is the caller and that U is the user, then builds the policy chain `[U, A, B]`. Every agent link carries its **current** registry status and allow-list.
3. An invalid chain is denied before OPA (audited with source `delegation`). `ACTION_PROPOSED` and `pending_actions.chain` record the chain, and an approval is re-decided with the same chain.
- Because the policy requires every agent in the chain to be allowed the tool, delegation can never give B's powers to A: research-assistant asking finance-assistant to query customers is denied. Suspending A also stops work it delegated.

### 4.5 Audit verification
`GET /v1/audit/verify?from=&to=` (also available as the CLI `warden audit verify`) recomputes every hash and checks every signature. It reports the first broken link. Demo: edit a row by hand in Postgres and watch verification fail.

---

## 5. Data model and contracts

### 5.1 Postgres tables (core)
```sql
agents(
  id text primary key,                 -- e.g. "finance-assistant"
  display_name text not null,
  owner_sub text not null,             -- Keycloak subject of the accountable human
  purpose text not null,
  risk_level text not null check (risk_level in ('low','medium','high')),
  status text not null check (status in ('draft','active','suspended','retired')),
  allowed_tools text[] not null,
  max_chain_depth int not null default 3,
  capture_prompts boolean not null default false,
  keycloak_client_id text not null unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

tools(
  name text primary key,               -- "send_email"
  description text not null,
  params_schema jsonb not null,        -- JSON Schema
  side_effect text not null check (side_effect in ('none','read','write','external')),
  default_classification text not null default 'internal'
);

pending_actions(
  id uuid primary key,
  agent_id text not null references agents(id),
  requester_sub text not null,
  chain jsonb not null,
  tool text not null references tools(name),
  params jsonb not null,
  params_sha256 text not null,
  reasons jsonb not null,
  required_role text not null,
  status text not null check (status in ('pending','approved','rejected','expired','executed')),
  decided_by text,
  decided_at timestamptz,
  expires_at timestamptz not null,
  trace_id text not null,
  created_at timestamptz not null default now()
);

audit_log(
  seq bigint primary key,           -- contiguous 1,2,3…, assigned by the writer under the advisory lock (a gap = a deleted row)
  ts timestamptz not null default now(),
  event_type text not null,            -- see 5.4
  trace_id text,
  agent_id text,
  actor_sub text,
  payload jsonb not null,              -- event body (no secrets, prompts hashed unless opted in)
  prev_hash text not null,             -- hex sha256 of previous entry_hash ('0'*64 for genesis)
  entry_hash text not null,            -- sha256(prev_hash || JCS(canonical_entry))
  signature text not null,             -- OpenBao transit ed25519 signature of entry_hash
  key_version int not null
);
```

**Append-only enforcement.**
- The app connects as role `warden_app`, which has `INSERT, SELECT` on `audit_log` and **no** `UPDATE`, `DELETE` or `TRUNCATE`.
- A `BEFORE UPDATE OR DELETE` trigger raises an exception as a second guard.
- Writes are serialised with `pg_advisory_xact_lock` so `prev_hash` is never forked.
- Payloads must be RFC 8785-safe JSON: no NaN/Infinity, integers within ±(2^53 − 1). Larger numbers go in as strings. An unsafe payload is rejected and nothing is written.
- Every N entries (default 100) or every 5 minutes, a **checkpoint** (`seq`, `entry_hash`, signature) is written to `exports/checkpoints.jsonl`. In production this goes to WORM or object-lock storage. That defends against someone with DB superuser rights rewriting the whole chain.

**Hash definition.** `canonical_entry = {seq, ts (RFC 3339 UTC), event_type, trace_id, agent_id, actor_sub, payload}`, serialised with **RFC 8785 JSON Canonicalization Scheme** (use the `rfc8785` Python package). Then `entry_hash = sha256(bytes.fromhex(prev_hash) + jcs_bytes).hexdigest()`.

### 5.2 Policy input (gateway → OPA)
`POST /v1/data/warden/authz/decision` with:
```json
{
  "input": {
    "request_id": "uuid",
    "trace_id": "hex",
    "time": "2026-12-07T10:00:00Z",
    "principal": {
      "user":  {"sub": "u-123", "username": "anita", "roles": ["analyst"]},
      "agent": {"id": "finance-assistant", "status": "active", "risk_level": "medium",
                "owner_sub": "u-900", "allowed_tools": ["read_file","send_email"]},
      "chain": [
        {"type": "user",  "id": "u-123"},
        {"type": "agent", "id": "finance-assistant", "status": "active",
         "allowed_tools": ["read_file","send_email"]}
      ]
    },
    "action": {
      "tool": "send_email",
      "side_effect": "external",
      "params": {"to": ["partner@example.org"], "subject": "...", "attachments": ["customers.csv"]},
      "params_sha256": "sha256 of JCS(params)"
    },
    "context": {
      "data_classification": "personal",
      "guardrails": {"pii_entities": ["EMAIL_ADDRESS","PERSON"], "injection_score": 0.05},
      "recipient_domains": ["example.org"],
      "internal_domains": ["warden.local"]
    },
    "approval": null
  }
}
```
When re-evaluating after approval, `approval` is `{"approver_sub": "...", "approver_roles": ["manager"], "params_sha256": "..."}`.

### 5.3 Policy output
```json
{"effect": "allow" | "deny" | "require_approval",
 "reasons": ["..."],
 "required_role": "manager",
 "policy_version": "git-sha or bundle revision"}
```
The starter policy is in `policies/warden/authz.rego`, with tests in `policies/warden/authz_test.rego`. Run them with `opa test policies -v`. `policies/scenarios/*.json` holds 16 input → expected-effect fixtures. The integration test must send each one to the running OPA and assert the effect.

Decision precedence: **deny > require_approval > allow**. A valid approval turns `require_approval` into `allow` but can never override a deny (for example, restricted data leaving the organisation).

### 5.4 Audit event types
`AGENT_REGISTERED`, `AGENT_UPDATED`, `AGENT_SUSPENDED`, `AGENT_REACTIVATED`, `AGENT_CREDENTIALS_REVOKED` (M4: outcome of the kill switch's revocation steps), `DELEGATION_GRANTED` (M4: an agent handed work to another agent), `ACTION_PROPOSED`, `GUARDRAIL_FINDINGS`, `POLICY_DECISION`, `APPROVAL_REQUESTED`, `APPROVAL_GRANTED`, `APPROVAL_REJECTED`, `APPROVAL_EXPIRED`, `ACTION_EXECUTED`, `ACTION_FAILED`, `MODEL_CALL`, `POLICY_BUNDLE_LOADED`, `CHECKPOINT`.

### 5.5 Action Gateway API (agent-facing)
| Method and path | Purpose | Responses |
|---|---|---|
| `POST /v1/actions/propose` | Body: `{tool, params, chain?}`. Headers: agent bearer token, `X-Warden-User-Token` | `200 {action_id, result}` · `202 {action_id, approval_id, reasons}` · `403 {action_id, reasons}` · `422` schema error |
| `GET /v1/actions/{action_id}` | Status of a pending or executed action | `{status, result?, reasons}` |

Full OpenAPI is generated by FastAPI at `/docs`. Keep handlers thin and put the logic in `warden_core/services/`.

**Identity on the gateway (as built in M2).** The agent authenticates with its own client-credentials token in `Authorization`; its identity is the token's `azp` (the Keycloak client id), looked up in `agents.keycloak_client_id`. The user it acts for is passed in `X-Warden-User-Token` and validated the same way (issuer, audience `warden-core`, expiry, signature via JWKS).

**Control API (governance_admin only).** `GET /v1/admin/agents`, `POST /v1/admin/agents` (register, starts as `draft` or `active`), `POST /v1/admin/agents/{id}/transition` with `{to, reason}`. Allowed moves: draft → active/retired, active → suspended/retired, suspended → active/retired; retired is final. Every change is audited before it takes effect.

**When the audit log or registry is unavailable** the gateway returns `503` and runs nothing. That deny can't be written to the audit log (the audit log is what failed), so it is visible in traces and service logs instead.

**Approvals (as built in M3).** `GET /v1/approvals` lists pending actions to people who hold the required role (they see the parameter values they decide on). `POST /v1/approvals/{id}/approve` first asks OPA `can_decide_approval` (approver is not the requester and has the required role), then re-runs guardrails and asks OPA for a decision with the approval in the input. The approved parameter hash comes from the signed `APPROVAL_REQUESTED` audit entry, not from `pending_actions`, so editing that table cannot swap parameters. `POST /v1/approvals/{id}/reject` needs the same authority. Agents poll `GET /v1/actions/{action_id}` for their own actions. Pending parameters are stored in `pending_actions` (database only, never the audit log). Expiry runs before every approval read or write.

**Console.** `/console` (Jinja2 + HTMX) logs in with Authorization Code + PKCE against the `warden-console` client. The access token is kept in a signed session cookie and re-validated on every page. State-changing requests need the session's CSRF token. Pages: Approvals, Agents (suspend/activate for governance_admin), Activity, Trace, Audit verify. Open to managers, governance admins and auditors.

**Added in M4.** `POST /v1/delegations` (agent; section 4.4), `POST /v1/agents/{id}/suspend` (governance_admin; section 4.3), `POST /v1/audit/model-calls` (model-gateway key; section 3.3), and the optional `X-Warden-Chain` header on `/v1/actions/propose`. `POST /v1/admin/agents/{id}/transition` now goes through the kill switch and adds `steps` to its answer. After an approval, the execution is audited on the trace of the original request, so one trace holds proposal, hold, approval and execution.

**Audit payloads for actions** hold the tool name, `params_sha256` and the parameter *keys*, never the parameter values (they can contain personal data). Results are stored as `result_sha256`.


---

## 6. Identity design
- **Keycloak realm `warden`** is imported at startup from `deploy/keycloak/realm-warden.json`.
  - Realm roles: `analyst`, `manager`, `governance_admin`, `auditor`.
  - Users: `anita` (analyst), `marko` (manager), `sara` (governance_admin), `olli` (auditor). Dev passwords live in `.env.example` and must never be reused.
  - One confidential client per agent (`agent-finance-assistant`, `agent-research-assistant`), using client credentials with an access-token lifetime of 5 minutes.
  - A `warden-console` public client with PKCE.
- warden-core validates JWTs against the realm JWKS. It checks issuer, audience, expiry, and that the agent client id matches the registry entry.
- **Enterprise swap:** any OIDC provider (Entra ID, Okta) works by changing the issuer and claim mapping in config. No code changes.

---

## 7. Guardrails (pluggable)
Interface: `Guardrail.check(action, context) -> Findings`. Run them in parallel with a total timeout of 500 ms, and fail closed.
- `PiiGuardrail`: pattern recognisers plus known customer names in the MVP (see `docs/decisions/0001-pii-detection.md`); Microsoft Presidio is the planned adapter. Recipient fields (`to`, `cc`, `bcc`) are not scanned as content. It outputs entity types and counts, **never the raw values**.
- `InjectionHeuristic`: regex and keyword score for instruction-like text in tool inputs and retrieved content. Later this can be swapped for a classifier.
- `DataClassifier`: decides the classification from the tool's default, file tags in `sample-docs/.classification.yaml`, and the PII findings.

Guardrails **inform** policy and never decide on their own.

---

## 8. Observability
- OpenTelemetry SDK in every service, auto-instrumenting FastAPI, httpx and psycopg. Context propagates through W3C `traceparent`.
- Span names: `gateway.propose`, `gateway.guardrails`, `gateway.policy`, `gateway.approval.wait`, `runner.execute`, `model.call`.
- Span attributes: `warden.agent_id`, `warden.tool`, `warden.decision`, `warden.policy_version`. **No PII in attributes.**
- Metrics, from Milestone 5: decision latency p50 and p95, decisions by effect, pending approvals, and suspend-to-block time.

**As built in M5.** `GET /metrics` on warden-core (Prometheus text format, no auth; it serves aggregates only). Counters are fed by `AuditWriter` after each committed append, so a dashboard and the audit log count the same events: `warden_audit_events_total{event_type}`, `warden_policy_decisions_total{effect,source}`, `warden_actions_total{tool,outcome}`, `warden_approvals_total{outcome}`, `warden_suspensions_total`, `warden_model_calls_total{status}`, `warden_model_tokens_total{kind}`, `warden_guardrail_findings_total{kind}`. Histograms: `warden_propose_seconds{status_code}` and `warden_suspend_to_block_seconds`. Gauges are read from Postgres at scrape time: `warden_agents{status}` and `warden_pending_approvals`. Labels are bounded (catalogue tool names, fixed effects, sources and outcomes) and never carry personal data. A metrics error never affects an audit write. Prometheus and Grafana (with a provisioned "Warden overview" dashboard) are an optional compose profile: `make metrics-up`, about 0.5 GB more.

---

## 9. Deployment: laptop (Docker Compose)
Networks:
- `control_net`: warden-core, opa, postgres, openbao, keycloak.
- `agent_net`: agent-runtime, model-gateway, warden-core, keycloak (token endpoint), otel-collector (so agents can send traces without joining `obs_net`). agent-runtime is on **no other network**; `make network-test` runs `agent_runtime.netcheck` inside it and fails if Postgres, OPA, OpenBao, tool-runner or Mailpit can be reached.
- `exec_net` (internal): warden-core, tool-runner, mailpit, sample-db.
- `obs_net`: otel-collector, jaeger, warden-core and Mailpit (its inbox UI is published from here, because ports cannot be published from the internal `exec_net`). Agent-zone services are deliberately not on it.

Ollama runs on the host. model-gateway reaches it through `host.docker.internal:11434`, using `extra_hosts: ["host.docker.internal:host-gateway"]`.
On Linux the Ollama service listens on 127.0.0.1 only by default, which containers cannot reach (model-gateway then returns 500, "Cannot connect to host host.docker.internal:11434"). Set `OLLAMA_HOST=0.0.0.0:11434` in a systemd override and allow port 11434 only from the Docker subnets (README, Prerequisites).

**Memory budget (target under 6 GB RAM, excluding Ollama):**

| Service | Approx. RAM |
|---|---|
| Keycloak | 700 MB (`KC_HEAP` capped) |
| Postgres | 200 MB |
| OPA, OpenBao, Mailpit | 200 MB total |
| OTel Collector + Jaeger | 400 MB |
| warden-core, tool-runner | 2 × 200 MB |
| agent-runtime (LangGraph) | 384 MB limit |
| model-gateway (LiteLLM proxy) | 768 MB limit |
| Guardrails (pattern-based, inside warden-core; Presidio + spaCy later adds about 500 MB) | under 20 MB |

The optional metrics profile (Prometheus + Grafana, 2 × 256 MB limits) is not started by `make up`.

As of M4 the `mem_limit` values in `docker-compose.yml` add up to about 3.6 GB (ceilings, not usage), inside the 6 GB budget.

Local LLM: `qwen2.5:7b-instruct` (Q4_K_M) fits in 6 GB of VRAM. If it's tight, fall back to `llama3.2:3b`. For hard reasoning, set a cloud API key in model-gateway.

**Later: Kubernetes.** k3d locally, then AKS, EKS or OpenShift. Helm chart in `deploy/helm/`, GitOps with Argo CD, OPA as a sidecar per gateway pod, NetworkPolicies mirroring the Docker networks, and gVisor through a RuntimeClass.

---

## 10. Demo scenario (must work end to end)
Agent **finance-assistant** (owner: sara, risk: medium, tools: `read_file`, `query_customers`, `send_email`):
1. anita asks: "Email the Q3 customer list to partner@example.org." The agent proposes `query_customers`, which is allowed (read-only, analyst).
2. The agent proposes `send_email` with a CSV attachment. Guardrails find PII and the classification is `personal`. OPA returns `require_approval` (role `manager`).
3. marko approves in the Console. The email shows up in Mailpit.
4. The Trace view shows the request end to end, and the audit timeline shows every event.
5. sara suspends the agent. The next proposal is denied within 5 s.
6. Tamper test: `UPDATE` one audit row as superuser. `warden audit verify` reports the broken link.

The same request from anita with `to: colleague@warden.local` is allowed without approval, because the domain is internal.

---

## 11. Security requirements (checklist)
Status at the end of the MVP (M5); each item names the check that proves it.
- [x] Fail closed on every dependency error: OPA, Postgres, the signer, guardrails, tool-runner, Keycloak on reactivation (`test_gateway.py`, `test_audit_log.py`, `test_approvals.py`, `test_killswitch.py`).
- [x] Agents can't reach Postgres, OPA, OpenBao or tool-runner: `make network-test`, run in CI on the full stack (M4/M5).
- [x] tool-runner rejects any call without a valid, unexpired execution token bound to `action_id` (`test_tool_runner_refuses_calls_without_a_valid_exec_token`, M2).
- [x] Approver ≠ requester, the approver has the required role, and the params hash is unchanged, read from the signed log (`test_approvals.py`).
- [x] No secrets or raw PII in logs, spans or audit payloads (`test_no_raw_pii_in_audit_logs_or_spans`). Reports and metrics are checked too (`test_reports.py`).
- [x] Audit writes can't be updated or deleted by the app role (`test_audit_log.py`).
- [x] Policy changes only through Git: OPA loads `policies/warden` from the repo, and its API is reachable only on `control_net`. The policy version is recorded in every decision (M5).
- [x] Dependencies are pinned (`uv.lock`, image tags). `pip-audit` and a Trivy image scan run in CI (M5).

## 12. Compliance mapping (for reports)
| Requirement | Warden evidence |
|---|---|
| EU AI Act Art. 9: risk management | Registry risk level, versioned policies, evaluation results |
| Art. 12: record-keeping | Signed hash-chained audit log, checkpoints |
| Art. 14: human oversight | Approval events, kill-switch events, suspend-to-block metric |
| Art. 15: robustness and cybersecurity | Guardrail findings, sandbox config, red-team test results |
| ISO/IEC 42001 | Agent ownership, lifecycle states, change history |

*This mapping supports compliance work but isn't legal advice.*

**As built in M5.** `GET /v1/reports/compliance?from=YYYY-MM-DD&to=YYYY-MM-DD&format=md|html|pdf` (roles `auditor` or `governance_admin`; default period is the last 30 days, at most one year; `to` as a date includes that day). The same report is available as `warden report --format pdf -o FILE`, `make report`, and under **Reports** in the Console. It is built from the audit log and the registry only (`services/warden_core/services/reports.py`, template `report_templates/compliance.md.j2`). PDF is rendered with WeasyPrint. Contents:
- Summary, plus **verification of the whole chain at report time**: OK, BROKEN (with the first broken seq) or UNAVAILABLE (signer down). It is never "OK" unless verified.
- Art. 9: agent inventory with owner, risk, status, allow-list and per-agent executed, held and denied counts. Policy versions in force, with first and last decision. Decisions by effect and by source. Most frequent deny reasons.
- Art. 12: how the log works, the chain result and entry counts.
- Art. 14: approvals (requested, granted, rejected, expired, median time to decide) and every kill-switch activation with suspend-to-block and the step outcomes.
- Art. 15: guardrail checks (personal data, possible injection, restricted data), the tool-runner sandbox runtime (`TOOL_RUNNER_RUNTIME`, set by `make up`), network isolation, red-team tests in CI, and model-call counts.
- ISO/IEC 42001: owners and every lifecycle change in the period (who, from → to, reason).
- Evidence, not data: the report contains no parameter values, customer data or prompts. Every value is HTML-escaped and pipe-escaped before it goes into a table, so an agent's display name cannot inject markup into the HTML or PDF.

**Policy versions (M5).** The gateway records a `policy_version` in every OPA `POLICY_DECISION`. It is a content hash over the Rego modules OPA has loaded (`GET /v1/policies`, cached for 5 s), so it is the same on a laptop and in CI. The first decision under a new version also writes `POLICY_BUNDLE_LOADED` with the version and the module names.

## 13. Roadmap after the MVP
- RFC 8693 token exchange for the `act` chain, replacing the signed header.
- gVisor, then Firecracker per execution.
- MCP gateway mode: Warden as a policy-enforcing proxy in front of MCP servers.
- Import or export of Cedar policies, to interoperate with AWS AgentCore Policy.
- Formal verification: prove policy properties (for example "no external send of `personal` data without approval") using Rego test coverage, then SMT-based analysis.
- Red-team evaluation suite in CI (prompt-injection corpus through the full stack).
