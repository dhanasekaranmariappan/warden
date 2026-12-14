"""M4: delegation chains (ARCHITECTURE 4.4). research-assistant hands work to
finance-assistant on behalf of anita; policy sees and checks the whole chain.

Needs WARDEN_TEST_ADMIN_DB_URL and OPA_URL (the real policy decides).
"""

from __future__ import annotations

from typing import Any

import jwt
import psycopg
import pytest
from fastapi.testclient import TestClient

from .conftest import PgDatabase
from .test_approvals import EMAIL_TO_PARTNER, MARKO, approve
from .test_approvals import make as make_approvals
from .test_gateway import ANITA, FINANCE, OPA_URL, RESEARCH, SARA, user_token
from .test_killswitch import FakeBao, FakeKeycloak

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not OPA_URL, reason="OPA_URL not set"),
]

READ = {"path": "q3-summary.md"}
BOB = user_token("bob", "analyst")


def make(db: PgDatabase) -> TestClient:
    client, _ = make_approvals(db)
    ks = client.app.state.deps.killswitch  # type: ignore[attr-defined]
    ks._identity, ks._secrets = FakeKeycloak(), FakeBao()
    return client


def grant(client: TestClient, agent: str, user: str, to: str, upstream: str | None = None) -> Any:
    headers = {"Authorization": f"Bearer {agent}", "X-Warden-User-Token": user}
    if upstream:
        headers["X-Warden-Chain"] = upstream
    return client.post("/v1/delegations", json={"to_agent": to}, headers=headers)


def propose_as(
    client: TestClient, agent: str, user: str, chain: str, tool: str, params: dict[str, Any]
) -> Any:
    return client.post(
        "/v1/actions/propose",
        json={"tool": tool, "params": params},
        headers={
            "Authorization": f"Bearer {agent}",
            "X-Warden-User-Token": user,
            "X-Warden-Chain": chain,
        },
    )


def research_to_finance(client: TestClient) -> str:
    r = grant(client, RESEARCH, ANITA, "finance-assistant")
    assert r.status_code == 200, r.text
    assert r.json()["chain"] == ["research-assistant", "finance-assistant"]
    return str(r.json()["chain_token"])


def test_delegated_read_is_allowed_and_the_chain_is_audited(db: PgDatabase) -> None:
    client = make(db)
    chain = research_to_finance(client)
    r = propose_as(client, FINANCE, ANITA, chain, "read_file", READ)
    assert r.status_code == 200, r.text
    with psycopg.connect(db.app_dsn) as conn:
        rows = conn.execute(
            "SELECT event_type, payload FROM audit_log "
            "WHERE event_type IN ('DELEGATION_GRANTED', 'ACTION_PROPOSED') ORDER BY seq"
        ).fetchall()
    assert rows[0][0] == "DELEGATION_GRANTED"
    assert rows[0][1]["chain"] == ["research-assistant"]
    assert rows[0][1]["to_agent"] == "finance-assistant"
    assert rows[1][1]["chain"] == ["research-assistant", "finance-assistant"]


def test_delegation_cannot_launder_a_tool_the_caller_may_not_use(db: PgDatabase) -> None:
    """finance may query customers; research may not. Asking finance to do it for
    research is still denied, because policy checks every agent in the chain."""
    client = make(db)
    chain = research_to_finance(client)
    r = propose_as(client, FINANCE, ANITA, chain, "query_customers", {"region": "EU"})
    assert r.status_code == 403
    assert (
        "agent 'research-assistant' in the delegation chain may not use 'query_customers'"
        in r.json()["decision"]["reasons"]
    )


def test_suspending_the_caller_stops_work_it_delegated(db: PgDatabase) -> None:
    client = make(db)
    chain = research_to_finance(client)
    r = client.post(
        "/v1/agents/research-assistant/suspend",
        json={"reason": "drill"},
        headers={"Authorization": f"Bearer {SARA}"},
    )
    assert r.status_code == 200
    r = propose_as(client, FINANCE, ANITA, chain, "read_file", READ)
    assert r.status_code == 403
    assert (
        "agent 'research-assistant' in the delegation chain is not active"
        in r.json()["decision"]["reasons"]
    )


@pytest.mark.parametrize(
    "case",
    ["forged", "other-agent", "other-user", "garbage"],
)
def test_bad_chain_tokens_are_denied_and_audited(db: PgDatabase, case: str) -> None:
    client = make(db)
    chain = research_to_finance(client)
    agent, user = FINANCE, ANITA
    if case == "forged":
        claims = jwt.decode(chain, options={"verify_signature": False})
        chain = jwt.encode(claims, "x" * 40, algorithm="HS256")
    elif case == "other-agent":
        agent = RESEARCH  # the grant was for finance-assistant
    elif case == "other-user":
        user = BOB
    else:
        chain = "not-a-token"
    r = propose_as(client, agent, user, chain, "read_file", READ)
    assert r.status_code == 403
    assert r.json()["decision"]["reasons"][0].startswith("invalid delegation chain")
    with psycopg.connect(db.app_dsn) as conn:
        source = conn.execute(
            "SELECT payload->>'source' FROM audit_log WHERE event_type = 'POLICY_DECISION' "
            "ORDER BY seq DESC LIMIT 1"
        ).fetchone()
    assert source == ("delegation",)


def test_chains_longer_than_three_are_denied(db: PgDatabase) -> None:
    client = make(db)
    first = research_to_finance(client)  # [anita, research] -> finance
    r = grant(client, FINANCE, ANITA, "research-assistant", upstream=first)
    assert r.status_code == 200
    assert r.json()["chain"] == ["research-assistant", "finance-assistant", "research-assistant"]
    r = propose_as(client, RESEARCH, ANITA, r.json()["chain_token"], "read_file", READ)
    assert r.status_code == 403
    assert "delegation chain is too long" in r.json()["decision"]["reasons"]


def test_grants_need_active_known_agents(db: PgDatabase) -> None:
    client = make(db)
    assert grant(client, RESEARCH, ANITA, "no-such-agent").status_code == 403
    assert grant(client, RESEARCH, ANITA, "research-assistant").status_code == 422
    client.post(
        "/v1/agents/finance-assistant/suspend",
        json={"reason": "drill"},
        headers={"Authorization": f"Bearer {SARA}"},
    )
    assert grant(client, RESEARCH, ANITA, "finance-assistant").status_code == 403


def test_an_approval_keeps_the_chain(db: PgDatabase) -> None:
    """A delegated send that needs approval is re-decided with the same chain. Here
    research may not send email, so even a manager's approval cannot make it run."""
    client = make(db)
    chain = research_to_finance(client)
    r = propose_as(client, FINANCE, ANITA, chain, "send_email", EMAIL_TO_PARTNER)
    assert r.status_code == 403  # denied up front: research may not use send_email
    assert (
        "agent 'research-assistant' in the delegation chain may not use 'send_email'"
        in r.json()["decision"]["reasons"]
    )
    # Directly (no chain) the same send needs approval, and the stored chain is [anita, finance]
    r = client.post(
        "/v1/actions/propose",
        json={"tool": "send_email", "params": EMAIL_TO_PARTNER},
        headers={"Authorization": f"Bearer {FINANCE}", "X-Warden-User-Token": ANITA},
    )
    assert r.status_code == 202
    with psycopg.connect(db.app_dsn) as conn:
        stored = conn.execute("SELECT chain FROM pending_actions").fetchone()
    assert stored is not None
    assert [link["id"] for link in stored[0]] == ["u-anita", "finance-assistant"]
    assert approve(client, r.json()["approval_id"], MARKO).status_code == 200


def test_approval_of_a_delegated_action_is_re_decided_with_the_full_chain(
    db: PgDatabase,
) -> None:
    """With a stand-in policy that always asks for approval, record what the real
    policy would see at approval time: the same three-link chain as at request time."""
    from .test_gateway import FakePolicy
    from .test_killswitch import make as make_fake

    class Recording(FakePolicy):
        def __init__(self) -> None:
            super().__init__("require_approval")
            self.chains: list[list[str]] = []

        def decide(self, policy_input: dict[str, Any]) -> Any:
            self.chains.append([x["id"] for x in policy_input["principal"]["chain"]])
            if policy_input["approval"] is not None:
                self.effect = "allow"
            return super().decide(policy_input)

    policy = Recording()
    client = make_fake(db, policy=policy)
    chain = research_to_finance(client)
    r = propose_as(client, FINANCE, ANITA, chain, "read_file", READ)
    assert r.status_code == 202
    assert approve(client, r.json()["approval_id"], MARKO).status_code == 200
    expected = ["u-anita", "research-assistant", "finance-assistant"]
    assert policy.chains == [expected, expected]
