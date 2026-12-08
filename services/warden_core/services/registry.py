"""Agent registry and tool catalogue. Every change is written to the audit log."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import psycopg
from psycopg.rows import dict_row

from warden_core.audit import AuditWriter

STATUSES = ("draft", "active", "suspended", "retired")

# Allowed lifecycle moves (ARCHITECTURE 3.1). Retired is final.
TRANSITIONS: dict[str, set[str]] = {
    "draft": {"active", "retired"},
    "active": {"suspended", "retired"},
    "suspended": {"active", "retired"},
    "retired": set(),
}

TRANSITION_EVENTS = {
    "active": "AGENT_REACTIVATED",
    "suspended": "AGENT_SUSPENDED",
    "retired": "AGENT_UPDATED",
}


class RegistryError(Exception):
    pass


@dataclass(frozen=True)
class Agent:
    id: str
    display_name: str
    owner_sub: str
    purpose: str
    risk_level: str
    status: str
    allowed_tools: list[str]
    keycloak_client_id: str
    max_chain_depth: int = 3

    def to_policy(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "risk_level": self.risk_level,
            "owner_sub": self.owner_sub,
            "allowed_tools": self.allowed_tools,
        }

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    params_schema: dict[str, Any]
    side_effect: str
    default_classification: str


_AGENT_COLS = (
    "id, display_name, owner_sub, purpose, risk_level, status, allowed_tools, "
    "keycloak_client_id, max_chain_depth"
)


class Registry:
    def __init__(self, dsn: str, audit: AuditWriter) -> None:
        self._dsn = dsn
        self._audit = audit

    def _one(self, sql: str, params: tuple[Any, ...]) -> dict[str, Any] | None:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            return conn.execute(sql, params).fetchone()

    def agent_by_client_id(self, client_id: str) -> Agent | None:
        row = self._one(
            f"SELECT {_AGENT_COLS} FROM agents WHERE keycloak_client_id = %s",  # noqa: S608
            (client_id,),
        )
        return Agent(**row) if row else None

    def agent(self, agent_id: str) -> Agent | None:
        row = self._one(f"SELECT {_AGENT_COLS} FROM agents WHERE id = %s", (agent_id,))  # noqa: S608
        return Agent(**row) if row else None

    def agents(self) -> list[Agent]:
        with psycopg.connect(self._dsn, row_factory=dict_row) as conn:
            rows = conn.execute(f"SELECT {_AGENT_COLS} FROM agents ORDER BY id").fetchall()  # noqa: S608
        return [Agent(**r) for r in rows]

    def tool(self, name: str) -> Tool | None:
        row = self._one(
            "SELECT name, description, params_schema, side_effect, default_classification "
            "FROM tools WHERE name = %s",
            (name,),
        )
        return Tool(**row) if row else None

    def register(self, agent: Agent, *, actor_sub: str) -> Agent:
        if agent.status not in ("draft", "active"):
            raise RegistryError("new agents start as draft or active")
        with psycopg.connect(self._dsn) as conn:
            try:
                conn.execute(
                    f"INSERT INTO agents ({_AGENT_COLS}) "  # noqa: S608
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        agent.id,
                        agent.display_name,
                        agent.owner_sub,
                        agent.purpose,
                        agent.risk_level,
                        agent.status,
                        agent.allowed_tools,
                        agent.keycloak_client_id,
                        agent.max_chain_depth,
                    ),
                )
            except psycopg.errors.UniqueViolation as exc:
                raise RegistryError("an agent with this id or client already exists") from exc
            except psycopg.errors.CheckViolation as exc:
                raise RegistryError(f"invalid agent fields: {exc.diag.constraint_name}") from exc
            self._audit.append(
                "AGENT_REGISTERED",
                {k: v for k, v in agent.to_dict().items() if k != "purpose"},
                agent_id=agent.id,
                actor_sub=actor_sub,
            )
        return agent

    def transition(self, agent_id: str, to: str, *, actor_sub: str, reason: str) -> Agent:
        current = self.agent(agent_id)
        if current is None:
            raise RegistryError("unknown agent")
        if to not in TRANSITIONS[current.status]:
            raise RegistryError(f"cannot move from {current.status} to {to}")
        # Audit first: if the audit write fails, the status does not change (fail closed).
        self._audit.append(
            TRANSITION_EVENTS[to],
            {"from": current.status, "to": to, "reason": reason},
            agent_id=agent_id,
            actor_sub=actor_sub,
        )
        with psycopg.connect(self._dsn) as conn:
            conn.execute(
                "UPDATE agents SET status = %s, updated_at = now() WHERE id = %s", (to, agent_id)
            )
        updated = self.agent(agent_id)
        assert updated is not None
        return updated
