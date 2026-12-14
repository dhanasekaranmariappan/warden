"""M2 acceptance checks: registry, Action Gateway, OPA, tool-runner, tracing.

Needs WARDEN_TEST_ADMIN_DB_URL (Postgres). Tests marked `opa` also need OPA_URL
(a running OPA loaded with policies/warden); CI provides both.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import jwt
import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from tool_runner.app import create_app as create_runner
from warden_common import exec_token
from warden_common.hashing import params_sha256
from warden_common.settings import Settings
from warden_core.api.app import build_deps, create_app
from warden_core.audit import LocalEd25519Signer, verify_chain
from warden_core.auth import TokenVerifier
from warden_core.services.policy import Decision, OpaClient

from .conftest import FakeBao, FakeKeycloak, PgDatabase

pytestmark = pytest.mark.integration

ROOT = Path(__file__).parents[2]
ISSUER = "http://localhost:8080/realms/warden"
SECRET = "test-exec-secret-0123456789abcdef-0123"
OPA_URL = os.environ.get("OPA_URL")
needs_opa = pytest.mark.skipif(not OPA_URL, reason="OPA_URL not set")

# One in-memory span exporter for the whole test session.
SPANS = InMemorySpanExporter()
if not isinstance(trace.get_tracer_provider(), TracerProvider):
    _provider = TracerProvider()
    _provider.add_span_processor(SimpleSpanProcessor(SPANS))
    trace.set_tracer_provider(_provider)

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _StaticKeys:
    class _K:
        key = _KEY.public_key()

    def get_signing_key_from_jwt(self, token: str) -> Any:
        return self._K()


def _token(**claims: Any) -> str:
    now = int(time.time())
    base = {"iss": ISSUER, "aud": ["warden-core"], "iat": now, "exp": now + 300}
    return jwt.encode({**base, **claims}, _KEY, algorithm="RS256")


def user_token(name: str, *roles: str) -> str:
    return _token(sub=f"u-{name}", preferred_username=name, realm_access={"roles": list(roles)})


def agent_token(client_id: str) -> str:
    return _token(sub=f"sa-{client_id}", azp=client_id)


ANITA = user_token("anita", "analyst")
SARA = user_token("sara", "governance_admin")
OLLI = user_token("olli", "auditor")
FINANCE = agent_token("agent-finance-assistant")
RESEARCH = agent_token("agent-research-assistant")


class FakePolicy:
    """Stands in for OPA where a test is about the gateway, not the rules."""

    def __init__(self, effect: str = "allow") -> None:
        self.effect, self.calls = effect, 0

    def decide(self, policy_input: dict[str, Any]) -> Decision:
        self.calls += 1
        return Decision(
            self.effect, ["fake"], "manager" if self.effect == "require_approval" else ""
        )

    def can_decide_approval(self, policy_input: dict[str, Any]) -> bool:
        return True


class CountingRunner(TestClient):
    calls = 0

    def post(self, *args: Any, **kwargs: Any) -> Any:  # type: ignore[override]
        CountingRunner.calls += 1
        return super().post(*args, **kwargs)


def make_client(db: PgDatabase, policy: Any) -> TestClient:
    settings = Settings(warden_app_db_url=db.app_dsn, tool_exec_secret=SECRET)
    CountingRunner.calls = 0
    runner = CountingRunner(create_runner(secret=SECRET))
    deps = build_deps(
        settings,
        signer=SIGNER,
        verifier=TokenVerifier(issuer=ISSUER, audience="warden-core", keys=_StaticKeys()),
        policy=policy,
        runner=runner,
        identity_admin=FakeKeycloak(),
        secret_revoker=FakeBao(),
    )
    return TestClient(create_app(deps))


SIGNER = LocalEd25519Signer()


def propose(client: TestClient, agent: str, user: str, tool: str, params: dict[str, Any]) -> Any:
    return client.post(
        "/v1/actions/propose",
        json={"tool": tool, "params": params},
        headers={"Authorization": f"Bearer {agent}", "X-Warden-User-Token": user},
    )


def audit_rows(dsn: str, trace_id: str) -> list[tuple[str, dict[str, Any]]]:
    with psycopg.connect(dsn) as conn:
        rows = conn.execute(
            "SELECT event_type, payload FROM audit_log WHERE trace_id = %s ORDER BY seq",
            (trace_id,),
        ).fetchall()
    return [(r[0], r[1]) for r in rows]


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    SPANS.clear()
    yield SPANS


# -- happy path ------------------------------------------------------------------------


def test_allowed_action_runs_and_is_audited(db: PgDatabase) -> None:
    client = make_client(db, FakePolicy("allow"))
    resp = propose(client, FINANCE, ANITA, "query_customers", {"region": "EU", "limit": 2})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["result"]["count"] == 2
    events = [e for e, _ in audit_rows(db.app_dsn, body["trace_id"])]
    assert events == [
        "ACTION_PROPOSED",
        "GUARDRAIL_FINDINGS",
        "POLICY_DECISION",
        "ACTION_EXECUTED",
    ]


def test_raw_params_never_reach_the_audit_log(db: PgDatabase) -> None:
    client = make_client(db, FakePolicy("deny"))
    secret_text = "Quarterly numbers for aino.virtanen@example.fi"
    body = propose(
        client,
        FINANCE,
        ANITA,
        "send_email",
        {"to": ["partner@example.org"], "subject": "Q3", "body": secret_text},
    ).json()
    dump = json.dumps(audit_rows(db.app_dsn, body["trace_id"]))
    assert "aino.virtanen" not in dump and "partner@example.org" not in dump
    assert (
        params_sha256({"to": ["partner@example.org"], "subject": "Q3", "body": secret_text}) in dump
    )


# -- registry checks happen before OPA ---------------------------------------------------


def test_unregistered_agent_is_denied_without_asking_opa(db: PgDatabase) -> None:
    policy = FakePolicy("allow")
    client = make_client(db, policy)
    resp = propose(
        client, agent_token("agent-rogue"), ANITA, "read_file", {"path": "q3-summary.md"}
    )
    assert resp.status_code == 403
    assert resp.json()["decision"]["reasons"] == ["agent is not registered"]
    assert policy.calls == 0 and CountingRunner.calls == 0


def test_suspended_agent_is_denied_without_asking_opa(db: PgDatabase) -> None:
    policy = FakePolicy("allow")
    client = make_client(db, policy)
    r = client.post(
        "/v1/admin/agents/finance-assistant/transition",
        json={"to": "suspended", "reason": "incident drill"},
        headers={"Authorization": f"Bearer {SARA}"},
    )
    assert r.status_code == 200 and r.json()["status"] == "suspended"
    resp = propose(client, FINANCE, ANITA, "read_file", {"path": "q3-summary.md"})
    assert resp.status_code == 403
    assert resp.json()["decision"]["reasons"] == ["agent is not active"]
    assert policy.calls == 0 and CountingRunner.calls == 0


# -- fail closed -------------------------------------------------------------------------


def test_opa_down_means_deny_audited_and_nothing_runs(db: PgDatabase) -> None:
    client = make_client(db, OpaClient("http://127.0.0.1:9", timeout=0.5))
    resp = propose(client, FINANCE, ANITA, "read_file", {"path": "q3-summary.md"})
    assert resp.status_code == 403
    assert resp.json()["decision"]["reasons"] == ["policy engine unavailable"]
    rows = audit_rows(db.app_dsn, resp.json()["trace_id"])
    assert [e for e, _ in rows] == ["ACTION_PROPOSED", "GUARDRAIL_FINDINGS", "POLICY_DECISION"]
    assert rows[2][1]["effect"] == "deny" and rows[2][1]["source"] == "fail-closed"
    assert CountingRunner.calls == 0


def test_schema_violation_is_rejected_before_policy(db: PgDatabase) -> None:
    policy = FakePolicy("allow")
    client = make_client(db, policy)
    resp = propose(client, FINANCE, ANITA, "query_customers", {"region": "MARS", "sql": "DROP"})
    assert resp.status_code == 422 and policy.calls == 0


# -- tool-runner -------------------------------------------------------------------------


def test_tool_runner_refuses_calls_without_a_valid_exec_token() -> None:
    runner = TestClient(create_runner(secret=SECRET))
    body = {"action_id": "a1", "tool": "query_customers", "params": {"region": "EU"}}
    assert runner.post("/v1/execute", json=body).status_code == 401
    wrong = exec_token.mint(
        SECRET,
        action_id="a1",
        tool="query_customers",
        params_sha256=params_sha256({"region": "NA"}),
    )
    r = runner.post("/v1/execute", json=body, headers={"X-Warden-Exec-Token": wrong})
    assert r.status_code == 401  # token was for different parameters
    forged = exec_token.mint(
        "another-secret-0123456789abcdef-012345",
        action_id="a1",
        tool="query_customers",
        params_sha256=params_sha256({"region": "EU"}),
    )
    r = runner.post("/v1/execute", json=body, headers={"X-Warden-Exec-Token": forged})
    assert r.status_code == 401


def test_read_file_cannot_escape_the_document_store() -> None:
    runner = TestClient(create_runner(secret=SECRET))
    params = {"path": "../customers.sql"}
    tok = exec_token.mint(
        SECRET, action_id="a2", tool="read_file", params_sha256=params_sha256(params)
    )
    r = runner.post(
        "/v1/execute",
        json={"action_id": "a2", "tool": "read_file", "params": params},
        headers={"X-Warden-Exec-Token": tok},
    )
    assert r.status_code == 400


# -- tracing -----------------------------------------------------------------------------


def test_one_trace_id_links_gateway_runner_and_audit(
    db: PgDatabase, spans: InMemorySpanExporter
) -> None:
    client = make_client(db, FakePolicy("allow"))
    resp = propose(client, FINANCE, ANITA, "read_file", {"path": "q3-summary.md"})
    assert resp.status_code == 200, resp.text
    trace_id = resp.json()["trace_id"]
    by_name = {s.name: format(s.context.trace_id, "032x") for s in spans.get_finished_spans()}
    for name in ("gateway.propose", "gateway.policy", "runner.execute"):
        assert by_name[name] == trace_id, name
    assert len(audit_rows(db.app_dsn, trace_id)) == 4


# -- control API -------------------------------------------------------------------------


def test_only_governance_admins_manage_agents(db: PgDatabase) -> None:
    client = make_client(db, FakePolicy())
    url = "/v1/admin/agents/finance-assistant/transition"
    body = {"to": "suspended", "reason": "not allowed"}
    assert client.post(url, json=body).status_code == 401
    assert (
        client.post(url, json=body, headers={"Authorization": f"Bearer {ANITA}"}).status_code == 403
    )
    assert (
        client.get("/v1/admin/agents", headers={"Authorization": f"Bearer {SARA}"}).status_code
        == 200
    )


def test_register_and_lifecycle_is_audited_and_chain_verifies(db: PgDatabase) -> None:
    client = make_client(db, FakePolicy())
    auth = {"Authorization": f"Bearer {SARA}"}
    new = {
        "id": "hr-helper",
        "display_name": "HR helper",
        "owner_sub": "sara",
        "purpose": "Answers HR policy questions",
        "risk_level": "low",
        "allowed_tools": ["read_file"],
        "keycloak_client_id": "agent-hr-helper",
    }
    assert client.post("/v1/admin/agents", json=new, headers=auth).status_code == 201
    url = "/v1/admin/agents/hr-helper/transition"
    assert (
        client.post(url, json={"to": "active", "reason": "approved"}, headers=auth).status_code
        == 200
    )
    assert (
        client.post(url, json={"to": "retired", "reason": "done"}, headers=auth).status_code == 200
    )
    r = client.post(url, json={"to": "active", "reason": "again"}, headers=auth)
    assert r.status_code == 409  # retired is final
    assert verify_chain(db.app_dsn, SIGNER).ok


# -- with the real policy ----------------------------------------------------------------


@needs_opa
@pytest.mark.parametrize(
    "path", sorted((ROOT / "policies" / "scenarios").glob("*.json")), ids=lambda p: p.stem
)
def test_gateway_policy_client_matches_every_scenario(path: Path) -> None:
    assert OPA_URL is not None
    data = json.loads(path.read_text())
    assert OpaClient(OPA_URL).decide(data["input"]).effect == data["expected_effect"]


@needs_opa
@pytest.mark.parametrize(
    ("agent", "user", "tool", "params", "status", "reason"),
    [
        (FINANCE, ANITA, "query_customers", {"region": "APAC"}, 200, None),
        (FINANCE, ANITA, "read_file", {"path": "travel-policy.md"}, 200, None),
        (
            RESEARCH,
            ANITA,
            "query_customers",
            {"region": "EU"},
            403,
            "not on this agent's allow-list",
        ),
        (
            FINANCE,
            OLLI,
            "send_email",
            {"to": ["a@warden.local"], "subject": "x", "body": "y"},
            403,
            "only analysts and managers",
        ),
    ],
    ids=["allow-query", "allow-read", "deny-tool-not-allowed", "deny-auditor-external"],
)
def test_end_to_end_with_real_opa(
    db: PgDatabase,
    agent: str,
    user: str,
    tool: str,
    params: dict[str, Any],
    status: int,
    reason: str | None,
) -> None:
    assert OPA_URL is not None
    client = make_client(db, OpaClient(OPA_URL))
    resp = propose(client, agent, user, tool, params)
    assert resp.status_code == status, resp.text
    if reason:
        assert any(reason in r for r in resp.json()["decision"]["reasons"])
