"""Guardrails interface. M2 ships a stub; Presidio PII detection and the injection
heuristic arrive in M3 behind this same interface (ARCHITECTURE 7).

Guardrails INFORM policy (they add findings to the OPA input). They never decide.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class Findings:
    data_classification: str
    pii_entities: list[str] = field(default_factory=list)
    injection_score: float = 0.0

    def to_policy(self) -> dict[str, Any]:
        return {"pii_entities": self.pii_entities, "injection_score": self.injection_score}


class Guardrails(Protocol):
    def check(self, tool: str, params: dict[str, Any], default_classification: str) -> Findings: ...


class StubGuardrails:
    """No detection yet: classification comes from the tool catalogue."""

    def check(self, tool: str, params: dict[str, Any], default_classification: str) -> Findings:
        return Findings(data_classification=default_classification)
