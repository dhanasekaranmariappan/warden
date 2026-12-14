"""Kill switch (ARCHITECTURE 4.3): one call stops an agent everywhere.

Order matters. The registry status changes FIRST: from that moment the gateway denies
every proposal from the agent before it even asks OPA, whatever happens next. Only then
do we revoke what the agent holds outside Warden:

  1. registry -> suspended          (blocks; audited as AGENT_SUSPENDED before it happens)
  2. Keycloak: disable the agent's client and log out its service-account sessions,
     so it cannot get a new token
  3. OpenBao: revoke every token issued from the agent's token role
  4. pending actions of the agent -> expired (each audited as APPROVAL_EXPIRED)
  5. AGENT_CREDENTIALS_REVOKED with the outcome of steps 2-4

Steps 2-4 are best effort: if Keycloak or OpenBao is down, the agent is still blocked by
step 1 and the failure is in the audit log for someone to follow up.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from warden_core.audit import AuditWriter
from warden_core.services.registry import Agent, Registry


class IdentityUnavailable(Exception):
    """The identity provider could not re-enable an agent; it stays suspended."""


class IdentityAdmin(Protocol):
    def set_client_enabled(self, client_id: str, enabled: bool) -> str:
        """Enable or disable the client; on disable also end its sessions. Returns a short
        outcome such as 'disabled'. Raises on failure."""
        ...


class SecretRevoker(Protocol):
    def revoke(self, client_id: str) -> str: ...


class PendingExpirer(Protocol):
    def expire_for_agent(self, agent_id: str, *, actor_sub: str, note: str) -> int: ...


@dataclass
class SuspendResult:
    agent: Agent
    blocked_after_ms: float
    steps: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent": self.agent.to_dict(),
            "blocked_after_ms": round(self.blocked_after_ms, 1),
            "steps": self.steps,
        }


class KillSwitch:
    def __init__(
        self,
        *,
        registry: Registry,
        audit: AuditWriter,
        pending: PendingExpirer,
        identity: IdentityAdmin | None,
        secrets: SecretRevoker | None,
    ) -> None:
        self._registry = registry
        self._audit = audit
        self._pending = pending
        self._identity = identity
        self._secrets = secrets

    def suspend(self, agent_id: str, *, actor_sub: str, reason: str) -> SuspendResult:
        started = time.monotonic()
        agent = self._registry.transition(agent_id, "suspended", actor_sub=actor_sub, reason=reason)
        blocked_ms = (time.monotonic() - started) * 1000

        steps: dict[str, Any] = {"keycloak": "not configured", "openbao": "not configured"}
        if self._identity is not None:
            steps["keycloak"] = _attempt(
                self._identity.set_client_enabled, agent.keycloak_client_id, False
            )
        if self._secrets is not None:
            steps["openbao"] = _attempt(self._secrets.revoke, agent.keycloak_client_id)
        try:
            steps["pending_expired"] = self._pending.expire_for_agent(
                agent.id, actor_sub=actor_sub, note="agent suspended"
            )
        except Exception as exc:  # noqa: BLE001  (recorded, agent already blocked)
            steps["pending_expired"] = f"failed: {type(exc).__name__}"

        self._audit.append(
            "AGENT_CREDENTIALS_REVOKED",
            {"blocked_after_ms": round(blocked_ms, 1), "steps": steps},
            agent_id=agent.id,
            actor_sub=actor_sub,
        )
        return SuspendResult(agent, blocked_ms, steps)

    def transition(self, agent_id: str, to: str, *, actor_sub: str, reason: str) -> dict[str, Any]:
        """Every lifecycle change from the API and the console goes through here, so a
        suspension always revokes credentials and a reactivation re-enables the client."""
        current = self._registry.agent(agent_id)
        if to == "suspended":
            return self.suspend(agent_id, actor_sub=actor_sub, reason=reason).to_dict()
        if to == "active" and current is not None and current.status == "suspended":
            return self.reactivate(agent_id, actor_sub=actor_sub, reason=reason).to_dict()
        agent = self._registry.transition(agent_id, to, actor_sub=actor_sub, reason=reason)
        return {"agent": agent.to_dict(), "steps": {}}

    def reactivate(self, agent_id: str, *, actor_sub: str, reason: str) -> SuspendResult:
        started = time.monotonic()
        # Identity first: if the client cannot be enabled the agent stays suspended.
        current = self._registry.agent(agent_id)
        if current is not None and self._identity is not None:
            try:
                self._identity.set_client_enabled(current.keycloak_client_id, True)
            except Exception as exc:  # noqa: BLE001
                raise IdentityUnavailable(
                    f"could not re-enable the agent's client ({type(exc).__name__}); "
                    "the agent stays suspended"
                ) from exc
        agent = self._registry.transition(agent_id, "active", actor_sub=actor_sub, reason=reason)
        return SuspendResult(agent, (time.monotonic() - started) * 1000, {"keycloak": "enabled"})


def _attempt(call: Callable[..., str], *args: Any) -> str:
    try:
        return str(call(*args))
    except Exception as exc:  # noqa: BLE001  (best effort, outcome is audited)
        return f"failed: {type(exc).__name__}"


# ======================================================================================
# Adapters
# ======================================================================================


class KeycloakAdmin:
    """Keycloak admin REST API with the warden-core-admin service account.

    realm_base is e.g. http://keycloak:8080/realms/warden; the admin API lives at
    http://keycloak:8080/admin/realms/warden.
    """

    def __init__(
        self, realm_base: str, client_id: str, client_secret: str, *, http: httpx.Client
    ) -> None:
        self._realm_base = realm_base.rstrip("/")
        self._admin = self._realm_base.replace("/realms/", "/admin/realms/", 1)
        self._client_id = client_id
        self._client_secret = client_secret
        self._http = http

    def _headers(self) -> dict[str, str]:
        r = self._http.post(
            f"{self._realm_base}/protocol/openid-connect/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
            },
        )
        r.raise_for_status()
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    def set_client_enabled(self, client_id: str, enabled: bool) -> str:
        h = self._headers()
        found = self._http.get(f"{self._admin}/clients", params={"clientId": client_id}, headers=h)
        found.raise_for_status()
        matches = found.json()
        if not matches:
            raise LookupError("client not found in Keycloak")
        internal_id = matches[0]["id"]
        rep = self._http.get(f"{self._admin}/clients/{internal_id}", headers=h)
        rep.raise_for_status()
        body = rep.json()
        body["enabled"] = enabled
        self._http.put(
            f"{self._admin}/clients/{internal_id}", json=body, headers=h
        ).raise_for_status()
        if enabled:
            return "enabled"
        sa = self._http.get(f"{self._admin}/clients/{internal_id}/service-account-user", headers=h)
        sa.raise_for_status()
        self._http.post(
            f"{self._admin}/users/{sa.json()['id']}/logout", headers=h
        ).raise_for_status()
        return "disabled, sessions logged out"


class OpenBaoTokenRevoker:
    """Revokes every OpenBao token created from the agent's token role
    (auth/token/create/<client id>), together with their child tokens and leases."""

    def __init__(self, addr: str, token: str, *, http: httpx.Client) -> None:
        self._addr = addr.rstrip("/")
        self._token = token
        self._http = http

    def revoke(self, client_id: str) -> str:
        r = self._http.put(
            f"{self._addr}/v1/sys/leases/revoke-prefix/auth/token/create/{client_id}",
            headers={"X-Vault-Token": self._token},
        )
        r.raise_for_status()
        return "tokens revoked"
