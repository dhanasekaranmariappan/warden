"""WardenToolClient: the ONLY way an agent can act (ARCHITECTURE 3.2).

Every tool an agent "has" is a proposal to warden-core's Action Gateway. The runtime
holds no tool implementations, no database or policy access, and no secrets beyond its
own Keycloak client credentials.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx
from opentelemetry import propagate

Status = Literal["executed", "denied", "pending", "failed"]


@dataclass
class Outcome:
    status: Status
    action_id: str = ""
    approval_id: str = ""
    result: Any = None
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "action_id": self.action_id,
            "approval_id": self.approval_id,
            "result": self.result,
            "reasons": self.reasons,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Outcome:
        return cls(
            status=d["status"],
            action_id=d.get("action_id", ""),
            approval_id=d.get("approval_id", ""),
            result=d.get("result"),
            reasons=list(d.get("reasons", [])),
        )


class AgentCredentials:
    """Client-credentials token for one agent, cached until shortly before it expires."""

    def __init__(self, token_url: str, client_id: str, client_secret: str, http: httpx.Client):
        self._url, self.client_id, self._secret, self._http = (
            token_url,
            client_id,
            client_secret,
            http,
        )
        self._token, self._exp = "", 0.0
        self._lock = threading.Lock()

    def token(self) -> str:
        with self._lock:
            if time.monotonic() < self._exp - 30:
                return self._token
            r = self._http.post(
                self._url,
                data={
                    "grant_type": "client_credentials",
                    "client_id": self.client_id,
                    "client_secret": self._secret,
                },
            )
            r.raise_for_status()
            body = r.json()
            self._token = str(body["access_token"])
            self._exp = time.monotonic() + float(body.get("expires_in", 60))
            return self._token


class StaticCredentials:
    """For tests: a fixed agent token."""

    def __init__(self, token: str, client_id: str = "") -> None:
        self._token, self.client_id = token, client_id

    def token(self) -> str:
        return self._token


class WardenToolClient:
    def __init__(
        self,
        core_url: str,
        credentials: AgentCredentials | StaticCredentials,
        user_token: str,
        *,
        http: httpx.Client,
        chain: str | None = None,
    ) -> None:
        self._core = core_url.rstrip("/")
        self._creds = credentials
        self._user_token = user_token
        self._http = http
        self.chain = chain

    def _headers(self, *, user: bool = True) -> dict[str, str]:
        h = {"Authorization": f"Bearer {self._creds.token()}"}
        if user:
            h["X-Warden-User-Token"] = self._user_token
        if self.chain:
            h["X-Warden-Chain"] = self.chain
        propagate.inject(h)  # the gateway joins this task's trace
        return h

    def propose(self, tool: str, params: dict[str, Any]) -> Outcome:
        try:
            r = self._http.post(
                f"{self._core}/v1/actions/propose",
                json={"tool": tool, "params": params},
                headers=self._headers(),
            )
        except httpx.HTTPError as exc:
            return Outcome("failed", reasons=[f"gateway unreachable: {type(exc).__name__}"])
        body: dict[str, Any] = _json(r)
        action_id = str(body.get("action_id", ""))
        reasons = [str(x) for x in body.get("decision", {}).get("reasons", [])]
        if r.status_code == 200:
            return Outcome("executed", action_id, result=body.get("result"))
        if r.status_code == 202:
            return Outcome("pending", action_id, str(body.get("approval_id", "")), reasons=reasons)
        if r.status_code in (403, 422):
            return Outcome("denied", action_id, reasons=reasons or [str(body.get("detail", ""))])
        error = body.get("error") or body.get("detail") or f"HTTP {r.status_code}"
        return Outcome("failed", action_id, reasons=[str(error)])

    def status(self, action_id: str) -> Outcome:
        """Where a held action stands. 'pending' until a human decided (or it expired)."""
        try:
            r = self._http.get(
                f"{self._core}/v1/actions/{action_id}", headers=self._headers(user=False)
            )
        except httpx.HTTPError:
            return Outcome("pending", action_id)  # transient: keep waiting
        body = _json(r)
        if r.status_code != 200:
            return Outcome("failed", action_id, reasons=[str(body.get("detail", r.status_code))])
        state = body.get("status")
        note = [str(body["decision_note"])] if body.get("decision_note") else []
        if state in ("pending", "approved"):
            return Outcome("pending", action_id, str(body.get("id", "")))
        if state == "executed":
            return Outcome("executed", action_id, result=body.get("result"))
        if state == "failed":
            return Outcome("failed", action_id, reasons=note)
        return Outcome("denied", action_id, reasons=note or [f"approval {state}"])

    def delegate(self, to_agent: str) -> str:
        """Ask warden-core for a signed chain so `to_agent` can act for the same user."""
        r = self._http.post(
            f"{self._core}/v1/delegations", json={"to_agent": to_agent}, headers=self._headers()
        )
        body = _json(r)
        if r.status_code != 200:
            raise PermissionError(str(body.get("detail", f"delegation refused ({r.status_code})")))
        return str(body["chain_token"])


def _json(r: httpx.Response) -> dict[str, Any]:
    try:
        body = r.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}
