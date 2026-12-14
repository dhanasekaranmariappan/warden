"""MODEL_CALL audit events reported by the model-gateway (ARCHITECTURE 3.3).

The schema forbids unknown fields, so prompt or completion TEXT cannot be smuggled into
the audit log: only hashes, counts, timings and ids are accepted.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from warden_core.audit import AuditWriter
from warden_core.services.registry import Registry

SHA256 = r"^[0-9a-f]{64}$"


class ModelCallEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    model: str = Field(min_length=1, max_length=200)
    agent_id: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    trace_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    prompt_sha256: str = Field(pattern=SHA256)
    completion_sha256: str | None = Field(default=None, pattern=SHA256)
    prompt_tokens: int = Field(ge=0, le=10_000_000)
    completion_tokens: int = Field(ge=0, le=10_000_000)
    latency_ms: int = Field(ge=0, le=86_400_000)
    status: Literal["success", "failure"]
    error_type: str | None = Field(default=None, max_length=100)


def record_model_call(audit: AuditWriter, registry: Registry, event: ModelCallEvent) -> None:
    payload = event.model_dump(exclude={"agent_id", "trace_id"}, exclude_none=True)
    agent = registry.agent(event.agent_id) if event.agent_id else None
    # The gateway sits in the untrusted agent zone: an id it reports is evidence, not proof.
    payload["reported_agent_id"] = event.agent_id
    payload["agent_registered"] = agent is not None
    audit.append(
        "MODEL_CALL",
        payload,
        trace_id=event.trace_id,
        agent_id=agent.id if agent else None,
        actor_sub="model-gateway",
    )
