"""OPA client: the Policy Decision Point. Fails closed."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

DECISION_PATH = "/v1/data/warden/authz/decision"
CAN_DECIDE_PATH = "/v1/data/warden/authz/can_decide_approval"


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

    def can_decide_approval(self, policy_input: dict[str, Any]) -> bool: ...


@dataclass(frozen=True)
class PolicyVersion:
    """Which policy decided: a hash over the Rego modules OPA has loaded."""

    version: str  # "sha256:<12 hex>" or "unknown"
    modules: tuple[str, ...] = ()


UNKNOWN_VERSION = PolicyVersion("unknown")


def policy_version_of(modules: list[dict[str, Any]]) -> PolicyVersion:
    """Content hash: the same .rego files give the same version wherever OPA loaded them
    from (the module ids contain file paths, which differ between laptop and CI)."""
    digests = sorted(hashlib.sha256(str(m.get("raw", "")).encode()).hexdigest() for m in modules)
    combined = hashlib.sha256("\n".join(digests).encode()).hexdigest()
    names = tuple(sorted(str(m.get("id", "")).rsplit("/", 1)[-1] for m in modules))
    return PolicyVersion(f"sha256:{combined[:12]}", names)


class OpaClient:
    def __init__(self, url: str, timeout: float = 2.0, version_ttl: float = 5.0) -> None:
        self._client = httpx.Client(base_url=url.rstrip("/"), timeout=timeout)
        self._version_ttl = version_ttl
        self._version = UNKNOWN_VERSION
        self._version_at = -1e9

    def version(self) -> PolicyVersion:
        """Cached for a few seconds; OPA reloads policies on change (--watch)."""
        now = time.monotonic()
        if now - self._version_at < self._version_ttl:
            return self._version
        try:
            resp = self._client.get("/v1/policies")
            resp.raise_for_status()
            modules = resp.json().get("result") or []
            self._version = policy_version_of(modules) if modules else UNKNOWN_VERSION
        except (httpx.HTTPError, ValueError):
            self._version = UNKNOWN_VERSION
        self._version_at = now
        return self._version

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

    def can_decide_approval(self, policy_input: dict[str, Any]) -> bool:
        """May this person approve or reject this pending action? Unavailable -> False."""
        try:
            resp = self._client.post(CAN_DECIDE_PATH, json={"input": policy_input})
            resp.raise_for_status()
            return resp.json().get("result") is True
        except (httpx.HTTPError, ValueError):
            return False
