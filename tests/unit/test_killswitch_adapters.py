"""The kill switch's Keycloak and OpenBao calls, checked against recorded HTTP traffic."""

from __future__ import annotations

import json

import httpx
from warden_core.services.killswitch import KeycloakAdmin, OpenBaoTokenRevoker

REALM = "http://keycloak:8080/realms/warden"


def _keycloak(calls: list[tuple[str, str, object]]) -> httpx.Client:
    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content and req.method == "PUT" else None
        calls.append((req.method, req.url.path, body))
        path = req.url.path
        if path.endswith("/openid-connect/token"):
            assert b"client_id=warden-core-admin" in req.content
            return httpx.Response(200, json={"access_token": "admin-token"})
        assert req.headers["Authorization"] == "Bearer admin-token"
        if path == "/admin/realms/warden/clients":
            assert req.url.params["clientId"] == "agent-finance-assistant"
            return httpx.Response(200, json=[{"id": "c-123"}])
        if path == "/admin/realms/warden/clients/c-123" and req.method == "GET":
            return httpx.Response(200, json={"id": "c-123", "clientId": "x", "enabled": True})
        if path == "/admin/realms/warden/clients/c-123" and req.method == "PUT":
            return httpx.Response(204)
        if path.endswith("/service-account-user"):
            return httpx.Response(200, json={"id": "u-sa-1"})
        if path == "/admin/realms/warden/users/u-sa-1/logout":
            return httpx.Response(204)
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_disable_puts_the_full_client_back_with_enabled_false_and_logs_out() -> None:
    calls: list[tuple[str, str, object]] = []
    admin = KeycloakAdmin(REALM, "warden-core-admin", "s", http=_keycloak(calls))
    assert admin.set_client_enabled("agent-finance-assistant", False).startswith("disabled")
    puts = [c for c in calls if c[0] == "PUT"]
    sent = {"id": "c-123", "clientId": "x", "enabled": False}
    assert puts == [("PUT", "/admin/realms/warden/clients/c-123", sent)]
    assert ("POST", "/admin/realms/warden/users/u-sa-1/logout", None) in calls


def test_enable_does_not_log_anyone_out() -> None:
    calls: list[tuple[str, str, object]] = []
    admin = KeycloakAdmin(REALM, "warden-core-admin", "s", http=_keycloak(calls))
    assert admin.set_client_enabled("agent-finance-assistant", True) == "enabled"
    assert not any(path.endswith("/logout") for _, path, _ in calls)


def test_openbao_revokes_the_agents_token_role_prefix() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(204)

    revoker = OpenBaoTokenRevoker(
        "http://openbao:8200/", "root", http=httpx.Client(transport=httpx.MockTransport(handler))
    )
    revoker.revoke("agent-finance-assistant")
    assert seen[0].method == "PUT"
    assert seen[0].url.path == (
        "/v1/sys/leases/revoke-prefix/auth/token/create/agent-finance-assistant"
    )
    assert seen[0].headers["X-Vault-Token"] == "root"
