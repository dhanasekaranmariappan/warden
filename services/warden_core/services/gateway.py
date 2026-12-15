"""Action Gateway: the Policy Enforcement Point (ARCHITECTURE 3.1, 4.1, 4.2).

propose():
  1. registry check (unknown / not active agent -> deny, OPA is NOT called)
  2. tool exists + JSON Schema validation of params
  3. guardrails -> findings (unavailable -> deny, fail closed)
  4. OPA decision (unavailable -> deny, fail closed)
  5. allow -> tool-runner with a per-execution token
     require_approval -> pending action + 202; a human decides later (approve / reject)
approve():
  OPA says who may decide (can_decide_approval), then re-decides with the approval in
  the input. The approved parameter hash is read back from the SIGNED audit log, so
  editing the pending_actions table cannot swap the parameters after a human saw them.
Raw parameters never go into the audit log: only their hash and their keys.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jsonschema
import psycopg
from opentelemetry import propagate, trace
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from warden_common import exec_token
from warden_common.hashing import params_sha256
from warden_common.telemetry import current_trace_id

from warden_core.audit import AuditWriter
from warden_core.auth import UserIdentity
from warden_core.services.delegation import ChainError, ChainSigner
from warden_core.services.guardrails import Findings, Guardrails, GuardrailUnavailable
from warden_core.services.policy import Decision, PolicyEngine, PolicyUnavailable, PolicyVersion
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
        dsn: str,
        approval_ttl: timedelta = timedelta(minutes=30),
        chains: ChainSigner | None = None,
    ) -> None:
        self._registry = registry
        self._policy = policy
        self._guardrails = guardrails
        self._audit = audit
        self._runner = runner
        self._exec_secret = exec_secret
        self._internal_domains = internal_domains
        self._dsn = dsn
        self._ttl = approval_ttl
        self._chains = chains
        self._recorded_policy_version: str | None = None
        self._version_lock = threading.Lock()

    # ==================================================================================
    # propose
    # ==================================================================================

    def propose(
        self,
        *,
        agent_client_id: str,
        user: UserIdentity,
        tool_name: str,
        params: dict[str, Any],
        delegation: str | None = None,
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

            # Delegation: the signed chain of who asked this agent (None = the user directly)
            prefix: list[dict[str, str]] = [{"type": "user", "id": user.sub}]
            chain_error = None
            if delegation:
                try:
                    if self._chains is None:
                        raise ChainError("delegation is not enabled")
                    prefix = self._chains.verify(
                        delegation, caller_agent_id=agent_id or "", user_sub=user.sub
                    )
                except ChainError as exc:
                    chain_error = str(exc)

            proposed: dict[str, Any] = {
                "action_id": action_id,
                "tool": tool_name,
                "params_sha256": p_hash,
                "param_keys": sorted(params),
                "agent_client_id": agent_client_id,
            }
            if delegation:
                proposed["chain"] = [link["id"] for link in prefix[1:]] + [agent_id]
            self._audit.append(
                "ACTION_PROPOSED",
                proposed,
                trace_id=trace_id,
                agent_id=agent_id,
                actor_sub=user.sub,
            )

            # 1. registry: decided here, before OPA, so a suspended agent can't even ask
            if agent is None or agent.status != "active":
                reason = "agent is not registered" if agent is None else "agent is not active"
                return self._deny(base, Decision("deny", [reason]), "registry", agent_id, user)
            if chain_error:
                d = Decision("deny", [chain_error])
                return self._deny(base, d, "delegation", agent_id, user)

            # 2. tool + schema
            tool = self._registry.tool(tool_name)
            if tool is None:
                d = Decision("deny", ["unknown tool"])
                return self._deny(base, d, "catalogue", agent_id, user)
            try:
                jsonschema.validate(params, tool.params_schema)
            except jsonschema.ValidationError as exc:
                d = Decision("deny", [f"parameters do not match the tool schema: {exc.message}"])
                result = self._deny(base, d, "schema", agent_id, user)
                result.status_code = 422
                return result

            # 3. guardrails
            findings = self._findings(tool_name, params, tool.default_classification)
            if findings is None:
                d = Decision("deny", ["guardrails unavailable"])
                return self._deny(base, d, "fail-closed", agent_id, user)
            self._audit.append(
                "GUARDRAIL_FINDINGS",
                {"action_id": action_id, **findings.to_audit()},
                trace_id=trace_id,
                agent_id=agent_id,
                actor_sub=user.sub,
            )

            # 4. policy
            policy_input = self._policy_input(
                base, user, agent, tool_name, tool.side_effect, params, p_hash, findings, prefix
            )
            decision = self._decide(policy_input)
            if decision is None:
                d = Decision("deny", ["policy engine unavailable"])
                return self._deny(base, d, "fail-closed", agent_id, user)
            self._audit_decision(base, decision, "opa", agent_id, user)
            span.set_attribute("warden.decision", decision.effect)

            if decision.effect == "deny":
                return GatewayResult(403, {**base, "decision": decision.to_dict()})
            if decision.effect == "require_approval":
                return self._create_pending(
                    base, user, agent, tool_name, params, p_hash, decision, findings, prefix
                )

            # 5. execute
            return self._execute(base, tool_name, params, p_hash, agent_id, user)

    # ==================================================================================
    # approvals
    # ==================================================================================

    def approve(self, approval_id: str, approver: UserIdentity) -> GatewayResult:
        self.expire_due()
        with tracer.start_as_current_span("gateway.approve") as span:
            row = self._pending(approval_id)
            if row is None:
                return GatewayResult(404, {"detail": "no such approval"})
            # Everything about this action stays on the trace of the original request,
            # so one trace shows proposal, hold, approval and execution end to end.
            base = {
                "action_id": str(row["action_id"]),
                "trace_id": row["trace_id"],
                "approval_id": approval_id,
            }
            if row["status"] != "pending":
                return GatewayResult(409, {**base, "detail": f"approval is {row['status']}"})

            agent = self._registry.agent(row["agent_id"])
            requester = UserIdentity(**row["requester"])
            if agent is None or agent.status != "active":
                self._close(approval_id, "rejected", approver, "agent is no longer active")
                d = Decision("deny", ["agent is no longer active"])
                return self._deny(base, d, "registry", row["agent_id"], approver)

            tool = self._registry.tool(row["tool"])
            assert tool is not None
            params: dict[str, Any] = row["params"]
            findings = self._findings(row["tool"], params, tool.default_classification)
            if findings is None:
                d = Decision("deny", ["guardrails unavailable"])
                return self._deny(base, d, "fail-closed", agent.id, approver)

            approved_hash = self._requested_hash(approval_id)
            current_hash = params_sha256(params)
            policy_input = self._policy_input(
                base,
                requester,
                agent,
                row["tool"],
                tool.side_effect,
                params,
                current_hash,
                findings,
                _chain_prefix(row["chain"]),
            )
            policy_input["approval"] = {
                "approver_sub": approver.sub,
                "approver_roles": approver.roles,
                "params_sha256": approved_hash,
            }

            # Who may decide is policy too (approver != requester, required role).
            if not self._policy.can_decide_approval(policy_input):
                d = Decision("deny", ["you are not allowed to decide this approval"])
                # The request stays pending for someone who may decide.
                return self._deny(base, d, "approval-authority", agent.id, approver)

            decision = self._decide(policy_input)
            if decision is None:
                d = Decision("deny", ["policy engine unavailable"])
                return self._deny(base, d, "fail-closed", agent.id, approver)
            self._audit_decision(base, decision, "opa", agent.id, approver)
            span.set_attribute("warden.decision", decision.effect)

            if decision.effect != "allow":
                self._close(approval_id, "rejected", approver, "; ".join(decision.reasons))
                return GatewayResult(403, {**base, "decision": decision.to_dict()})

            self._audit.append(
                "APPROVAL_GRANTED",
                {
                    "approval_id": approval_id,
                    "action_id": base["action_id"],
                    "params_sha256": approved_hash,
                },
                trace_id=row["trace_id"],
                agent_id=agent.id,
                actor_sub=approver.sub,
            )
            self._close(approval_id, "approved", approver, "approved")
            result = self._execute(base, row["tool"], params, current_hash, agent.id, requester)
            final = "executed" if result.status_code == 200 else "failed"
            self._set(approval_id, status=final, result=result.body.get("result"))
            return result

    def reject(self, approval_id: str, approver: UserIdentity, note: str) -> GatewayResult:
        self.expire_due()
        row = self._pending(approval_id)
        if row is None:
            return GatewayResult(404, {"detail": "no such approval"})
        base = {"action_id": str(row["action_id"]), "approval_id": approval_id}
        if row["status"] != "pending":
            return GatewayResult(409, {**base, "detail": f"approval is {row['status']}"})
        agent = self._registry.agent(row["agent_id"])
        tool = self._registry.tool(row["tool"])
        if agent is None or tool is None:
            return GatewayResult(409, {**base, "detail": "agent or tool no longer exists"})
        probe = self._policy_input(
            {**base, "trace_id": row["trace_id"]},
            UserIdentity(**row["requester"]),
            agent,
            row["tool"],
            tool.side_effect,
            row["params"],
            row["params_sha256"],
            Findings(data_classification=tool.default_classification),
            _chain_prefix(row["chain"]),
        )
        probe["approval"] = {
            "approver_sub": approver.sub,
            "approver_roles": approver.roles,
            "params_sha256": "",
        }
        if not self._policy.can_decide_approval(probe):
            return GatewayResult(
                403, {**base, "detail": "you are not allowed to decide this approval"}
            )
        self._audit.append(
            "APPROVAL_REJECTED",
            {"approval_id": approval_id, "action_id": base["action_id"], "note_chars": len(note)},
            trace_id=row["trace_id"],
            agent_id=row["agent_id"],
            actor_sub=approver.sub,
        )
        self._close(approval_id, "rejected", approver, note)
        return GatewayResult(200, {**base, "status": "rejected"})

    def expire_due(self) -> int:
        """Pending actions past their TTL become 'expired' (= denied). Each one is audited."""
        return self._expire("expires_at <= now()", (), "system", "approval window expired")

    def expire_for_agent(self, agent_id: str, *, actor_sub: str, note: str) -> int:
        """Kill switch: every pending action of this agent is expired (= denied)."""
        return self._expire("agent_id = %s", (agent_id,), actor_sub, note)

    def _expire(self, where: str, params: tuple[Any, ...], actor: str, note: str) -> int:
        expired = 0
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn, conn.transaction():
            rows = conn.execute(
                "SELECT id, action_id, agent_id, trace_id FROM pending_actions "  # noqa: S608
                f"WHERE status = 'pending' AND {where} FOR UPDATE SKIP LOCKED",
                params,
            ).fetchall()
            for r in rows:
                self._audit.append(
                    "APPROVAL_EXPIRED",
                    {"approval_id": str(r["id"]), "action_id": str(r["action_id"]), "note": note},
                    trace_id=r["trace_id"],
                    agent_id=r["agent_id"],
                    actor_sub=actor,
                )
                conn.execute(
                    "UPDATE pending_actions SET status = 'expired', decided_at = now(), "
                    "decided_by = %s, decision_note = %s WHERE id = %s",
                    (actor, note, r["id"]),
                )
                expired += 1
        return expired

    def pending(self, status: str = "pending") -> list[dict[str, Any]]:
        """Approval inbox. Parameter VALUES are shown to approvers here (they need them to
        decide); they are never written to logs or the audit log."""
        self.expire_due()
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(
                "SELECT id, action_id, agent_id, requester, tool, params, reasons, findings, "
                "required_role, status, decided_by, decided_at, expires_at, trace_id, created_at "
                "FROM pending_actions WHERE status = %s ORDER BY created_at DESC LIMIT 100",
                (status,),
            ).fetchall()
        return [_jsonable(r) for r in rows]

    def action_status(self, action_id: str, agent_client_id: str) -> GatewayResult:
        """For an agent polling after a 202: only its own actions."""
        self.expire_due()
        try:
            uuid.UUID(action_id)
        except ValueError:
            return GatewayResult(404, {"detail": "no such action"})
        agent = self._registry.agent_by_client_id(agent_client_id)
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            row = conn.execute(
                "SELECT id, action_id, agent_id, status, decision_note, result "
                "FROM pending_actions WHERE action_id = %s",
                (action_id,),
            ).fetchone()
        if row is None or agent is None or row["agent_id"] != agent.id:
            return GatewayResult(404, {"detail": "no such action"})
        return GatewayResult(200, _jsonable(row))

    # ==================================================================================
    # delegation
    # ==================================================================================

    def grant_delegation(
        self,
        *,
        agent_client_id: str,
        user: UserIdentity,
        to_agent: str,
        upstream: str | None = None,
    ) -> GatewayResult:
        """Agent (caller) wants to hand part of the user's task to agent `to_agent`."""
        if self._chains is None:
            return GatewayResult(404, {"detail": "delegation is not enabled"})
        caller = self._registry.agent_by_client_id(agent_client_id)
        target = self._registry.agent(to_agent)
        if caller is None or caller.status != "active":
            return GatewayResult(403, {"detail": "calling agent is not active"})
        if target is None or target.status != "active":
            return GatewayResult(403, {"detail": "target agent is not registered or not active"})
        if target.id == caller.id:
            return GatewayResult(422, {"detail": "an agent cannot delegate to itself"})
        prefix: list[dict[str, str]] = [{"type": "user", "id": user.sub}]
        if upstream:
            try:
                prefix = self._chains.verify(upstream, caller_agent_id=caller.id, user_sub=user.sub)
            except ChainError as exc:
                return GatewayResult(403, {"detail": str(exc)})
        chain = [*prefix, {"type": "agent", "id": caller.id}]
        grant = self._chains.mint(user_sub=user.sub, chain=chain, to_agent=target.id)
        self._audit.append(
            "DELEGATION_GRANTED",
            {
                "grant_id": grant.grant_id,
                "to_agent": target.id,
                "chain": [link["id"] for link in chain[1:]],
                "expires_in": grant.expires_in,
            },
            trace_id=current_trace_id() or None,
            agent_id=caller.id,
            actor_sub=user.sub,
        )
        return GatewayResult(
            200,
            {
                "grant_id": grant.grant_id,
                "chain_token": grant.token,
                "chain": [link["id"] for link in chain[1:]] + [target.id],
                "expires_in": grant.expires_in,
            },
        )

    # ==================================================================================
    # internals
    # ==================================================================================

    def _findings(self, tool: str, params: dict[str, Any], default: str) -> Findings | None:
        with tracer.start_as_current_span("gateway.guardrails"):
            try:
                return self._guardrails.check(tool, params, default)
            except GuardrailUnavailable:
                return None

    def _decide(self, policy_input: dict[str, Any]) -> Decision | None:
        with tracer.start_as_current_span("gateway.policy") as pspan:
            try:
                decision = self._policy.decide(policy_input)
            except PolicyUnavailable:
                pspan.set_attribute("warden.decision", "deny")
                return None
            pspan.set_attribute("warden.decision", decision.effect)
            return decision

    def _policy_input(
        self,
        base: dict[str, Any],
        user: UserIdentity,
        agent: Agent,
        tool: str,
        side_effect: str,
        params: dict[str, Any],
        p_hash: str,
        findings: Findings,
        prefix: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        """prefix = who asked this agent: [user] or, when delegated, [user, agent A, ...].
        Every agent link gets its CURRENT status and allow-list from the registry."""
        links: list[dict[str, Any]] = [{"type": "user", "id": user.sub}]
        for link in (prefix or [])[1:]:
            upstream = self._registry.agent(link["id"])
            links.append(
                {"type": "agent", **upstream.to_policy()}
                if upstream
                else {"type": "agent", "id": link["id"], "status": "unknown", "allowed_tools": []}
            )
        links.append({"type": "agent", **agent.to_policy()})
        return {
            "request_id": base["action_id"],
            "trace_id": base.get("trace_id", ""),
            "principal": {
                "user": user.to_policy(),
                "agent": agent.to_policy(),
                "chain": links,
            },
            "action": {
                "tool": tool,
                "side_effect": side_effect,
                "params": params,
                "params_sha256": p_hash,
            },
            "context": {
                "data_classification": findings.data_classification,
                "guardrails": findings.to_policy(),
                "recipient_domains": _recipient_domains(params),
                "internal_domains": self._internal_domains,
            },
            "approval": None,
        }

    def _create_pending(
        self,
        base: dict[str, Any],
        user: UserIdentity,
        agent: Agent,
        tool: str,
        params: dict[str, Any],
        p_hash: str,
        decision: Decision,
        findings: Findings,
        prefix: list[dict[str, str]],
    ) -> GatewayResult:
        approval_id = str(uuid.uuid4())
        expires_at = datetime.now(UTC) + self._ttl
        chain = [*prefix, {"type": "agent", "id": agent.id}]
        # Audit first, with the parameter hash: this signed entry is what approval checks.
        self._audit.append(
            "APPROVAL_REQUESTED",
            {
                "approval_id": approval_id,
                "action_id": base["action_id"],
                "tool": tool,
                "params_sha256": p_hash,
                "required_role": decision.required_role,
                "reasons": decision.reasons,
                "expires_at": expires_at.isoformat(),
            },
            trace_id=base["trace_id"],
            agent_id=agent.id,
            actor_sub=user.sub,
        )
        requester = {"sub": user.sub, "username": user.username, "roles": user.roles}
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                """INSERT INTO pending_actions (id, action_id, agent_id, requester_sub, requester,
                       chain, tool, params, params_sha256, reasons, findings, required_role,
                       status, expires_at, trace_id)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s,%s)""",
                (
                    approval_id,
                    base["action_id"],
                    agent.id,
                    user.sub,
                    Jsonb(requester),
                    Jsonb(chain),
                    tool,
                    Jsonb(params),
                    p_hash,
                    Jsonb(decision.reasons),
                    Jsonb(findings.to_audit()),
                    decision.required_role or "manager",
                    expires_at,
                    base["trace_id"],
                ),
            )
        return GatewayResult(
            202,
            {
                **base,
                "status": "pending_approval",
                "approval_id": approval_id,
                "expires_at": expires_at.isoformat(),
                "decision": decision.to_dict(),
            },
        )

    def _requested_hash(self, approval_id: str) -> str:
        """The parameter hash recorded in the signed APPROVAL_REQUESTED audit entry."""
        with psycopg.connect(self._dsn) as conn:
            row = conn.execute(
                "SELECT payload->>'params_sha256' FROM audit_log "
                "WHERE event_type = 'APPROVAL_REQUESTED' AND payload->>'approval_id' = %s "
                "ORDER BY seq LIMIT 1",
                (approval_id,),
            ).fetchone()
        return str(row[0]) if row and row[0] else ""

    def _pending(self, approval_id: str) -> dict[str, Any] | None:
        try:
            uuid.UUID(approval_id)
        except ValueError:
            return None
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            return conn.execute(
                "SELECT * FROM pending_actions WHERE id = %s", (approval_id,)
            ).fetchone()

    def _close(self, approval_id: str, status: str, by: UserIdentity, note: str) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "UPDATE pending_actions SET status = %s, decided_by = %s, decided_at = now(), "
                "decision_note = %s WHERE id = %s AND status = 'pending'",
                (status, by.username, note[:500], approval_id),
            )

    def _set(self, approval_id: str, *, status: str, result: Any) -> None:
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "UPDATE pending_actions SET status = %s, result = %s WHERE id = %s",
                (status, Jsonb(result), approval_id),
            )

    def _audit_decision(
        self,
        base: dict[str, Any],
        decision: Decision,
        source: str,
        agent_id: str | None,
        user: UserIdentity,
    ) -> None:
        payload: dict[str, Any] = {
            "action_id": base["action_id"],
            "source": source,
            **decision.to_dict(),
        }
        if source == "opa":
            payload["policy_version"] = self._policy_version()
        self._audit.append(
            "POLICY_DECISION",
            payload,
            trace_id=base.get("trace_id") or None,
            agent_id=agent_id,
            actor_sub=user.sub,
        )

    def _policy_version(self) -> str:
        """The version of the policy OPA used. The first decision under a new version also
        writes POLICY_BUNDLE_LOADED, so the log shows when each policy came into force."""
        version_fn = getattr(self._policy, "version", None)
        if version_fn is None:
            return "unknown"
        pv: PolicyVersion = version_fn()
        if pv.version == "unknown":
            return pv.version
        with self._version_lock:
            self._record_version(pv)
        return pv.version

    def _record_version(self, pv: PolicyVersion) -> None:
        if self._recorded_policy_version is None:
            with psycopg.connect(self._dsn) as conn:
                row = conn.execute(
                    "SELECT payload->>'policy_version' FROM audit_log "
                    "WHERE event_type = 'POLICY_BUNDLE_LOADED' ORDER BY seq DESC LIMIT 1"
                ).fetchone()
            self._recorded_policy_version = row[0] if row else ""
        if pv.version != self._recorded_policy_version:
            self._audit.append(
                "POLICY_BUNDLE_LOADED",
                {"policy_version": pv.version, "modules": list(pv.modules)},
                trace_id=current_trace_id() or None,
                actor_sub="system",
            )
            self._recorded_policy_version = pv.version

    def _deny(
        self,
        base: dict[str, Any],
        decision: Decision,
        source: str,
        agent_id: str | None,
        user: UserIdentity,
    ) -> GatewayResult:
        trace.get_current_span().set_attribute("warden.decision", "deny")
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
            error = f"tool runner unreachable: {type(exc).__name__}"
            return self._failed(base, tool, error, agent_id, user)
        if resp.status_code != 200:
            error = f"tool runner returned {resp.status_code}"
            return self._failed(base, tool, error, agent_id, user)

        result = resp.json().get("result")
        digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
        self._audit.append(
            "ACTION_EXECUTED",
            {"action_id": base["action_id"], "tool": tool, "result_sha256": digest},
            trace_id=base.get("trace_id") or None,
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
            trace_id=base.get("trace_id") or None,
            agent_id=agent_id,
            actor_sub=user.sub,
        )
        return GatewayResult(502, {**base, "error": error})


def _chain_prefix(chain: list[dict[str, str]]) -> list[dict[str, str]]:
    """Stored chain [user, ..., agent] -> the part before the acting agent."""
    return [{"type": str(x["type"]), "id": str(x["id"])} for x in chain[:-1]]


def _recipient_domains(params: dict[str, Any]) -> list[str]:
    to = params.get("to")
    if not isinstance(to, list):
        return []
    return sorted({str(addr).rsplit("@", 1)[-1].lower() for addr in to if "@" in str(addr)})


def _jsonable(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in row.items():
        if isinstance(v, datetime):
            out[k] = v.isoformat()
        elif isinstance(v, uuid.UUID):
            out[k] = str(v)
        else:
            out[k] = v
    return out
