"""M4 acceptance: the kill switch blocks an agent within 5 seconds (ARCHITECTURE 4.3).

Needs WARDEN_TEST_ADMIN_DB_URL. The real-OpenBao test also needs WARDEN_TEST_OPENBAO_ADDR.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient
from tool_runner.app import create_app as create_runner
from warden_common.settings import Settings
from warden_core.api.app import build_deps, create_app
from warden_core.auth import TokenVerifier
from warden_core.services.killswitch import OpenBaoTokenRevoker

from .conftest import PgDatabase
from .test_gateway import (
    ANITA,
    FINANCE,
    ISSUER,
    OLLI,
    SARA,
    SECRET,
    SIGNER,
    FakePolicy,
    _StaticKeys,
    propose,
)

pytestmark = pytest.mark.integration

BAO_ADDR = os.environ.get("WARDEN_TEST_OPENBAO_ADDR")
BAO_TOKEN = os.environ.get("OPENBAO_DEV_ROOT_TOKEN", "dev-root-token")
READ = {"path": "q3-summary.md"}


class FakeKeycloak:
    """Records calls. `delay` simulates a slow or hanging Keycloak."""

    def __init__(self, delay: float = 0.0, fail: bool = False) -> None:
        self.delay, self.fail = delay, fail
        self.calls: list[tuple[str, bool]] = []

    def set_client_enabled(self, client_id: str, enabled: bool) -> str:
        time.sleep(self.delay)
        if self.fail:
            raise httpx.ConnectError("keycloak down")
        self.calls.append((client_id, enabled))
        return "enabled" if enabled else "disabled, sessions logged out"


class FakeBao:
    def __init__(self) -> None:
        self.revoked: list[str] = []

    def revoke(self, client_id: str) -> str:
        self.revoked.append(client_id)
        return "tokens revoked"


def make(
    db: PgDatabase, policy: Any = None, identity: Any = None, secrets: Any = None
) -> TestClient:
    settings = Settings(warden_app_db_url=db.app_dsn, tool_exec_secret=SECRET)
    deps = build_deps(
        settings,
        signer=SIGNER,
        verifier=TokenVerifier(issuer=ISSUER, audience="warden-core", keys=_StaticKeys()),
        policy=policy or FakePolicy("allow"),
        runner=TestClient(create_runner(secret=SECRET)),
        identity_admin=identity or FakeKeycloak(),
        secret_revoker=secrets or FakeBao(),
    )
    return TestClient(create_app(deps))


def suspend(client: TestClient, token: str = SARA) -> Any:
    return client.post(
        "/v1/agents/finance-assistant/suspend",
        json={"reason": "incident drill"},
        headers={"Authorization": f"Bearer {token}"},
    )


def events(dsn: str, agent_id: str) -> list[tuple[str, dict[str, Any]]]:
    with psycopg.connect(dsn) as conn:
        rows = conn.execute(
            "SELECT event_type, payload FROM audit_log WHERE agent_id = %s ORDER BY seq",
            (agent_id,),
        ).fetchall()
    return [(r[0], r[1]) for r in rows]


def test_suspend_runs_every_step_and_audits_them(db: PgDatabase) -> None:
    kc, bao = FakeKeycloak(), FakeBao()
    client = make(db, policy=FakePolicy("require_approval"), identity=kc, secrets=bao)
    pending = propose(client, FINANCE, ANITA, "read_file", READ)
    assert pending.status_code == 202

    r = suspend(client)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent"]["status"] == "suspended"
    assert body["steps"] == {
        "keycloak": "disabled, sessions logged out",
        "openbao": "tokens revoked",
        "pending_expired": 1,
    }
    assert kc.calls == [("agent-finance-assistant", False)]
    assert bao.revoked == ["agent-finance-assistant"]

    with psycopg.connect(db.app_dsn) as conn:
        row = conn.execute("SELECT status, decision_note FROM pending_actions").fetchone()
    assert row == ("expired", "agent suspended")

    kinds = [e for e, _ in events(db.app_dsn, "finance-assistant")]
    tail = kinds[-3:]
    assert tail == ["AGENT_SUSPENDED", "APPROVAL_EXPIRED", "AGENT_CREDENTIALS_REVOKED"]


def test_suspend_to_block_is_under_five_seconds_even_with_a_hanging_keycloak(
    db: PgDatabase,
) -> None:
    """An agent keeps proposing in a loop while sara pulls the switch. Keycloak takes
    3 s to answer; the agent must be blocked long before that, by the registry."""
    client = make(db, identity=FakeKeycloak(delay=3.0))
    assert propose(client, FINANCE, ANITA, "read_file", READ).status_code == 200

    blocked_at: list[float] = []
    stop = threading.Event()

    def agent_loop() -> None:
        while not stop.is_set():
            r = propose(client, FINANCE, ANITA, "read_file", READ)
            if r.status_code == 403 and "agent is not active" in r.json()["decision"]["reasons"]:
                blocked_at.append(time.monotonic())
                return
            time.sleep(0.02)

    worker = threading.Thread(target=agent_loop)
    worker.start()
    started = time.monotonic()
    assert suspend(client).status_code == 200
    worker.join(timeout=10)
    stop.set()

    assert blocked_at, "the agent was never blocked"
    suspend_to_block = blocked_at[0] - started
    print(f"suspend-to-block: {suspend_to_block * 1000:.0f} ms")
    assert suspend_to_block < 5.0
    # ...and well before the slow Keycloak call finished: the registry did it.
    assert suspend_to_block < 3.0


def test_agent_is_blocked_even_when_keycloak_and_openbao_are_down(db: PgDatabase) -> None:
    class DeadBao:
        def revoke(self, client_id: str) -> str:
            raise httpx.ConnectError("openbao down")

    client = make(db, identity=FakeKeycloak(fail=True), secrets=DeadBao())
    r = suspend(client)
    assert r.status_code == 200
    assert r.json()["steps"]["keycloak"] == "failed: ConnectError"
    assert r.json()["steps"]["openbao"] == "failed: ConnectError"
    denied = propose(client, FINANCE, ANITA, "read_file", READ)
    assert denied.status_code == 403
    assert denied.json()["decision"]["reasons"] == ["agent is not active"]
    # The failures are evidence for a human to follow up.
    revoked = [p for e, p in events(db.app_dsn, "finance-assistant") if e.endswith("REVOKED")]
    assert revoked[-1]["steps"]["keycloak"] == "failed: ConnectError"


def test_only_governance_admins_can_pull_the_switch(db: PgDatabase) -> None:
    client = make(db)
    assert suspend(client, OLLI).status_code == 403
    assert suspend(client, ANITA).status_code == 403
    assert propose(client, FINANCE, ANITA, "read_file", READ).status_code == 200


def test_reactivation_re_enables_the_client(db: PgDatabase) -> None:
    kc = FakeKeycloak()
    client = make(db, identity=kc)
    suspend(client)
    r = client.post(
        "/v1/admin/agents/finance-assistant/transition",
        json={"to": "active", "reason": "drill over"},
        headers={"Authorization": f"Bearer {SARA}"},
    )
    assert r.status_code == 200, r.text
    assert kc.calls == [("agent-finance-assistant", False), ("agent-finance-assistant", True)]
    assert propose(client, FINANCE, ANITA, "read_file", READ).status_code == 200


def test_reactivation_fails_closed_when_keycloak_cannot_enable(db: PgDatabase) -> None:
    client = make(db, identity=FakeKeycloak())
    suspend(client)
    client.app.state.deps.killswitch._identity = FakeKeycloak(fail=True)  # type: ignore[attr-defined]
    r = client.post(
        "/v1/admin/agents/finance-assistant/transition",
        json={"to": "active", "reason": "drill over"},
        headers={"Authorization": f"Bearer {SARA}"},
    )
    assert r.status_code == 502 and "stays suspended" in r.json()["detail"]
    assert propose(client, FINANCE, ANITA, "read_file", READ).status_code == 403


@pytest.mark.skipif(not BAO_ADDR, reason="WARDEN_TEST_OPENBAO_ADDR not set")
def test_real_openbao_tokens_from_the_agent_role_stop_working(db: PgDatabase) -> None:
    assert BAO_ADDR is not None
    bao = httpx.Client(base_url=BAO_ADDR, headers={"X-Vault-Token": BAO_TOKEN}, timeout=5)
    role = "agent-finance-assistant"
    bao.post(f"/v1/auth/token/roles/{role}", json={"orphan": True}).raise_for_status()
    created = bao.post(f"/v1/auth/token/create/{role}", json={"ttl": "1h"})
    created.raise_for_status()
    agent_secret = created.json()["auth"]["client_token"]

    def alive() -> bool:
        r = httpx.get(
            f"{BAO_ADDR}/v1/auth/token/lookup-self", headers={"X-Vault-Token": agent_secret}
        )
        return r.status_code == 200

    assert alive()
    client = make(db, secrets=OpenBaoTokenRevoker(BAO_ADDR, BAO_TOKEN, http=httpx.Client()))
    r = suspend(client)
    assert r.json()["steps"]["openbao"] == "tokens revoked"
    assert not alive()
