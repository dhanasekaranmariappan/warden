"""Action Gateway: the Policy Enforcement Point (ARCHITECTURE 3.1, 4.1).

propose():
  1. registry check (unknown / not active agent -> deny, OPA is NOT called)
  2. tool exists + JSON Schema validation of params
  3. guardrails (findings only)
  4. OPA decision           (unavailable -> deny, fail closed)
  5. allow -> tool-runner with a per-execution token
Every step is a span under one trace id, and every outcome is in the audit log.
Raw parameters never go into the audit log: only their hash and their keys.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
import jsonschema
from opentelemetry import propagate, trace
from warden_common import exec_token
from warden_common.hashing import params_sha256
from warden_common.telemetry import current_trace_id

from warden_core.audit import AuditWriter
from warden_core.auth import UserIdentity
from warden_core.services.guardrails import Guardrails
from warden_core.services.policy import Decision, PolicyEngine, PolicyUnavailable
from warden_core.services.registry import Agent, Registry

tracer = trace.get_tracer("warden.gateway")


@dataclass
class GatewayResult:
    status_code: int
    body: dict[str, Any] = field(default_factory=dict)


class Gateway:
    def __init__(
        self,
        *,
        registry: Registry,
        policy: PolicyEngine,
        guardrails: Guardrails,
        audit: AuditWriter,
        runner: httpx.Client,
        exec_secret: str,
        internal_domains: list[str],
    ) -> None:
        self._registry = registry
        self._policy = policy
        self._guardrails = guardrails
        self._audit = audit
        self._runner = runner
        self._exec_secret = exec_secret
        self._internal_domains = internal_domains

    # -- public -----------------------------------------------------------------------

    def propose(
        self, *, agent_client_id: str, user: UserIdentity, tool_name: str, params: dict[str, Any]
    ) -> GatewayResult:
        with tracer.start_as_current_span("gateway.propose") as span:
            action_id = str(uuid.uuid4())
            trace_id = current_trace_id()
            span.set_attribute("warden.tool", tool_name)
            p_hash = params_sha256(params)
            base = {"action_id": action_id, "trace_id": trace_id}

            agent = self._registry.agent_by_client_id(agent_client_id)
            agent_id = agent.id if agent else None
            if agent_id:
                span.set_attribute("warden.agent_id", agent_id)

            self._audit.append(
                "ACTION_PROPOSED",
                {
                    "action_id": action_id,
                    "tool": tool_name,
                    "params_sha256": p_hash,
                    "param_keys": sorted(params),
                    "agent_client_id": agent_client_id,
                },
                trace_id=trace_id,
                agent_id=agent_id,
                actor_sub=user.sub,
            )

            # 1. registry: decided here, before OPA, so a suspended agent can't even ask
            if agent is None or agent.status != "active":
                reason = "agent is not registered" if agent is None else "agent is not active"
                return self._deny(
                    base, Decision("deny", [reason]), "registry", agent_id, user, span
                )

            # 2. tool + schema
            tool = self._registry.tool(tool_name)
            if tool is None:
                return self._deny(
                    base, Decision("deny", ["unknown tool"]), "catalogue", agent_id, user, span
                )
            try:
                jsonschema.validate(params, tool.params_schema)
            except jsonschema.ValidationError as exc:
                d = Decision("deny", [f"parameters do not match the tool schema: {exc.message}"])
                result = self._deny(base, d, "schema", agent_id, user, span)
                result.status_code = 422
                return result

            # 3. guardrails
            with tracer.start_as_current_span("gateway.guardrails"):
                findings = self._guardrails.check(tool_name, params, tool.default_classification)

            # 4. policy
            policy_input = self._policy_input(
                action_id, trace_id, user, agent, tool_name, tool.side_effect, params, p_hash
            )
            policy_input["context"] = {
                "data_classification": findings.data_classification,
                "guardrails": findings.to_policy(),
                "recipient_domains": _recipient_domains(params),
                "internal_domains": self._internal_domains,
            }
            with tracer.start_as_current_span("gateway.policy") as pspan:
                try:
                    decision = self._policy.decide(policy_input)
                except PolicyUnavailable:
                    decision = Decision("deny", ["policy engine unavailable"])
                    pspan.set_attribute("warden.decision", "deny")
                    return self._deny(base, decision, "fail-closed", agent_id, user, span)
                pspan.set_attribute("warden.decision", decision.effect)

            self._audit_decision(base, decision, "opa", agent_id, user)
            span.set_attribute("warden.decision", decision.effect)

            if decision.effect == "deny":
                return GatewayResult(403, {**base, "decision": decision.to_dict()})
            if decision.effect == "require_approval":
                # The approval inbox arrives in M3; until then nothing runs.
                return GatewayResult(
                    202, {**base, "status": "pending_approval", "decision": decision.to_dict()}
                )

            # 5. execute
            return self._execute(base, tool_name, params, p_hash, agent_id, user)

    # -- internals ----------------------------------------------------------------------

    def _policy_input(
        self,
        action_id: str,
        trace_id: str,
        user: UserIdentity,
        agent: Agent,
        tool: str,
        side_effect: str,
        params: dict[str, Any],
        p_hash: str,
    ) -> dict[str, Any]:
        agent_link = {"type": "agent", **agent.to_policy()}
        return {
            "request_id": action_id,
            "trace_id": trace_id,
            "principal": {
                "user": user.to_policy(),
                "agent": agent.to_policy(),
                "chain": [{"type": "user", "id": user.sub}, agent_link],
            },
            "action": {
                "tool": tool,
                "side_effect": side_effect,
                "params": params,
                "params_sha256": p_hash,
            },
            "approval": None,
        }

    def _audit_decision(
        self,
        base: dict[str, Any],
        decision: Decision,
        source: str,
        agent_id: str | None,
        user: UserIdentity,
    ) -> None:
        self._audit.append(
            "POLICY_DECISION",
            {"action_id": base["action_id"], "source": source, **decision.to_dict()},
            trace_id=base["trace_id"],
            agent_id=agent_id,
            actor_sub=user.sub,
        )

    def _deny(
        self,
        base: dict[str, Any],
        decision: Decision,
        source: str,
        agent_id: str | None,
        user: UserIdentity,
        span: trace.Span,
    ) -> GatewayResult:
        span.set_attribute("warden.decision", "deny")
        self._audit_decision(base, decision, source, agent_id, user)
        return GatewayResult(403, {**base, "decision": decision.to_dict()})

    def _execute(
        self,
        base: dict[str, Any],
        tool: str,
        params: dict[str, Any],
        p_hash: str,
        agent_id: str | None,
        user: UserIdentity,
    ) -> GatewayResult:
        token = exec_token.mint(
            self._exec_secret, action_id=base["action_id"], tool=tool, params_sha256=p_hash
        )
        headers = {"X-Warden-Exec-Token": token}
        propagate.inject(headers)  # carries the trace id to the runner
        try:
            resp = self._runner.post(
                "/v1/execute",
                json={"action_id": base["action_id"], "tool": tool, "params": params},
                headers=headers,
            )
        except httpx.HTTPError as exc:
            return self._failed(
                base, tool, f"tool runner unreachable: {type(exc).__name__}", agent_id, user
            )
        if resp.status_code != 200:
            return self._failed(
                base, tool, f"tool runner returned {resp.status_code}", agent_id, user
            )

        result = resp.json().get("result")
        digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
        self._audit.append(
            "ACTION_EXECUTED",
            {"action_id": base["action_id"], "tool": tool, "result_sha256": digest},
            trace_id=base["trace_id"],
            agent_id=agent_id,
            actor_sub=user.sub,
        )
        return GatewayResult(
            200, {**base, "decision": {"effect": "allow", "reasons": []}, "result": result}
        )

    def _failed(
        self, base: dict[str, Any], tool: str, error: str, agent_id: str | None, user: UserIdentity
    ) -> GatewayResult:
        self._audit.append(
            "ACTION_FAILED",
            {"action_id": base["action_id"], "tool": tool, "error": error},
            trace_id=base["trace_id"],
            agent_id=agent_id,
            actor_sub=user.sub,
        )
        return GatewayResult(502, {**base, "error": error})


def _recipient_domains(params: dict[str, Any]) -> list[str]:
    to = params.get("to")
    if not isinstance(to, list):
        return []
    return sorted({str(addr).rsplit("@", 1)[-1].lower() for addr in to if "@" in str(addr)})
