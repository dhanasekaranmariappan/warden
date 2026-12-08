"""OPA client: the Policy Decision Point. Fails closed."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

DECISION_PATH = "/v1/data/warden/authz/decision"


class PolicyUnavailable(Exception):
    """OPA could not be reached or answered badly. The caller must deny."""


@dataclass(frozen=True)
class Decision:
    effect: str  # allow | deny | require_approval
    reasons: list[str] = field(default_factory=list)
    required_role: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"effect": self.effect, "reasons": self.reasons, "required_role": self.required_role}


class PolicyEngine(Protocol):
    def decide(self, policy_input: dict[str, Any]) -> Decision: ...


class OpaClient:
    def __init__(self, url: str, timeout: float = 2.0) -> None:
        self._client = httpx.Client(base_url=url.rstrip("/"), timeout=timeout)

    def decide(self, policy_input: dict[str, Any]) -> Decision:
        try:
            resp = self._client.post(DECISION_PATH, json={"input": policy_input})
            resp.raise_for_status()
            result = resp.json().get("result")
        except (httpx.HTTPError, ValueError) as exc:
            raise PolicyUnavailable(f"policy engine unavailable: {type(exc).__name__}") from exc
        if not isinstance(result, dict) or result.get("effect") not in {
            "allow",
            "deny",
            "require_approval",
        }:
            raise PolicyUnavailable("policy engine returned no valid decision")
        return Decision(
            effect=str(result["effect"]),
            reasons=[str(r) for r in result.get("reasons", [])],
            required_role=str(result.get("required_role", "")),
        )
