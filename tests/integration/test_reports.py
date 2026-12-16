"""M5: compliance report, Prometheus metrics and policy versions.

Needs WARDEN_TEST_ADMIN_DB_URL and OPA_URL.
"""

from __future__ import annotations

from typing import Any

import httpx
import psycopg
import pytest
from fastapi.testclient import TestClient
from warden_core.services import reports
from warden_core.services.policy import OpaClient, policy_version_of

from .conftest import PgDatabase
from .test_approvals import (
    ANITA,
    EMAIL_TO_PARTNER,
    FINANCE,
    MARKO,
    OLLI,
    SECRET_VALUES,
    approve,
    make,
)
from .test_gateway import OPA_URL, SARA, SIGNER, propose
from .test_killswitch import FakeBao, FakeKeycloak

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(not OPA_URL, reason="OPA_URL not set"),
]


def demo_period(db: PgDatabase, policy: Any = None) -> TestClient:
    """A small version of the ARCHITECTURE 10 demo, so the report has something to show."""
    client, _ = make(db, policy=policy)
    ks = client.app.state.deps.killswitch  # type: ignore[attr-defined]
    ks._identity, ks._secrets = FakeKeycloak(), FakeBao()
    assert propose(client, FINANCE, ANITA, "query_customers", {"region": "EU"}).status_code == 200
    held = propose(client, FINANCE, ANITA, "send_email", EMAIL_TO_PARTNER)
    assert approve(client, held.json()["approval_id"], MARKO).status_code == 200
    assert propose(client, FINANCE, ANITA, "http_get", {"url": "https://x.org"}).status_code == 403
    r = client.post(
        "/v1/agents/finance-assistant/suspend",
        json={"reason": "incident drill"},
        headers={"Authorization": f"Bearer {SARA}"},
    )
    assert r.status_code == 200
    return client


def get_report(client: TestClient, token: str = OLLI, **params: str) -> httpx.Response:
    return client.get(
        "/v1/reports/compliance", params=params, headers={"Authorization": f"Bearer {token}"}
    )


def test_report_for_the_demo_period_shows_the_chain_as_ok(db: PgDatabase) -> None:
    client = demo_period(db)
    r = get_report(client)
    assert r.status_code == 200, r.text
    md = r.text
    assert "**Audit chain:** **OK**" in md
    assert "| Audit chain verification | **OK** |" in md
    # Art. 9: inventory with owners, decisions, policy version
    assert "| finance-assistant (Finance assistant) |" in md
    assert "sha256:" in md
    assert "| deny |" in md and "| allow |" in md and "| require_approval |" in md
    assert "| tool 'http_get' is not on this agent's allow-list | 1 |" in md
    # Art. 14: one approval, granted; one kill switch
    assert "| 1 | 1 | 0 | 0 |" in md
    assert "| finance-assistant | sara |" in md and "disabled, sessions logged out" in md
    # ISO 42001: lifecycle history
    assert "AGENT_SUSPENDED" in md and "active → suspended" in md and "incident drill" in md
    # Evidence, not data: no customer names or addresses in the report
    for secret in SECRET_VALUES:
        assert secret not in md


def test_pdf_and_html(db: PgDatabase) -> None:
    client = demo_period(db)
    pdf = get_report(client, format="pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF") and len(pdf.content) > 5000
    assert "attachment" in pdf.headers["content-disposition"]
    page = get_report(client, format="html")
    assert page.headers["content-type"].startswith("text/html")
    assert "<table>" in page.text and "Art. 14" in page.text


def test_decisions_audited_before_m5_without_a_source_do_not_break_the_report(
    db: PgDatabase,
) -> None:
    """An upgraded install has POLICY_DECISION rows from M2-M4 with no "source" (and no
    policy_version). The append-only log cannot be fixed up, so the report must cope."""
    client = demo_period(db)
    audit = client.app.state.deps.audit  # type: ignore[attr-defined]
    audit.append(
        "POLICY_DECISION",
        {"action_id": "pre-m5", "effect": "allow", "reasons": []},
        agent_id="finance-assistant",
        actor_sub="u-anita",
    )
    r = get_report(client)
    assert r.status_code == 200, r.text
    assert "| not recorded (before M5) | 1 |" in r.text
    assert "**Audit chain:** **OK**" in r.text


def test_values_cannot_inject_markup_into_the_report(db: PgDatabase) -> None:
    client, _ = make(db)
    r = client.post(
        "/v1/admin/agents",
        json={
            "id": "markup-agent",
            "display_name": "<script>alert(1)</script> | evil",
            "owner_sub": "u-sara",
            "purpose": "test",
            "risk_level": "low",
            "allowed_tools": ["read_file"],
            "keycloak_client_id": "agent-markup",
        },
        headers={"Authorization": f"Bearer {SARA}"},
    )
    assert r.status_code in (200, 201), r.text
    page = get_report(client, format="html").text
    assert "<script>" not in page
    assert "&lt;script&gt;" in page


@pytest.mark.parametrize("token", [ANITA, MARKO])
def test_only_auditors_and_governance_admins_get_reports(db: PgDatabase, token: str) -> None:
    client, _ = make(db)
    assert get_report(client, token).status_code == 403
    assert get_report(client, SARA).status_code == 200


def test_bad_periods_are_refused(db: PgDatabase) -> None:
    client, _ = make(db)
    assert get_report(client, **{"from": "2026-12-10", "to": "2026-12-01"}).status_code == 422
    assert get_report(client, **{"from": "2020-01-01", "to": "2026-12-01"}).status_code == 422
    assert get_report(client, format="docx").status_code == 422


def test_a_tampered_log_makes_the_report_say_broken(db: PgDatabase) -> None:
    client = demo_period(db)
    with psycopg.connect(db.admin_dsn) as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute(
            "UPDATE audit_log SET payload = jsonb_set(payload, '{effect}', '\"allow\"') "
            "WHERE seq = (SELECT min(seq) FROM audit_log WHERE event_type = 'POLICY_DECISION' "
            "AND payload->>'effect' = 'deny')"
        )
    md = get_report(client).text
    assert "**Audit chain:** **BROKEN**" in md and "hash mismatch" in md


def test_signer_down_is_reported_as_unavailable_not_ok(db: PgDatabase) -> None:
    demo_period(db)

    def down() -> Any:
        raise httpx.ConnectError("openbao down")

    report = reports.build_report(db.app_dsn, *reports.parse_period(None, None), verify=down)
    assert report.chain_status == "UNAVAILABLE"
    assert "**UNAVAILABLE**" in reports.render_markdown(report)


# -- metrics --------------------------------------------------------------------------------


def test_metrics_count_decisions_and_show_gauges_without_personal_data(db: PgDatabase) -> None:
    client = demo_period(db)
    text = client.get("/metrics").text
    # allow: the query, and the re-decision when marko approved the e-mail
    assert 'warden_policy_decisions_total{effect="allow",source="opa"} 2.0' in text
    assert 'warden_policy_decisions_total{effect="deny",source="opa"} 1.0' in text
    assert 'warden_policy_decisions_total{effect="require_approval",source="opa"} 1.0' in text
    assert 'warden_approvals_total{outcome="granted"} 1.0' in text
    assert 'warden_actions_total{outcome="executed",tool="send_email"} 1.0' in text
    assert 'warden_agents{status="suspended"} 1.0' in text
    assert "warden_suspend_to_block_seconds_count 1.0" in text
    assert 'warden_propose_seconds_count{status_code="202"} 1.0' in text
    for secret in SECRET_VALUES:
        assert secret not in text


# -- policy versions --------------------------------------------------------------------------


def test_every_opa_decision_records_the_policy_version_and_changes_are_logged(
    db: PgDatabase,
) -> None:
    assert OPA_URL is not None
    opa = httpx.Client(base_url=OPA_URL)
    expected = policy_version_of(opa.get("/v1/policies").json()["result"]).version
    client, _ = make(db, policy=OpaClient(OPA_URL, version_ttl=0))
    propose(client, FINANCE, ANITA, "query_customers", {"region": "EU"})
    propose(client, FINANCE, ANITA, "query_customers", {"region": "EU"})

    def events(kind: str) -> list[dict[str, Any]]:
        with psycopg.connect(db.app_dsn) as conn:
            rows = conn.execute(
                "SELECT payload FROM audit_log WHERE event_type = %s ORDER BY seq", (kind,)
            ).fetchall()
        return [r[0] for r in rows]

    assert {p["policy_version"] for p in events("POLICY_DECISION")} == {expected}
    assert [p["policy_version"] for p in events("POLICY_BUNDLE_LOADED")] == [expected]

    extra = "package warden.extra\n\nmarker := true\n"
    opa.put("/v1/policies/m5-test-extra", content=extra).raise_for_status()
    try:
        propose(client, FINANCE, ANITA, "query_customers", {"region": "EU"})
    finally:
        opa.delete("/v1/policies/m5-test-extra").raise_for_status()
    loaded = events("POLICY_BUNDLE_LOADED")
    assert len(loaded) == 2 and loaded[1]["policy_version"] != expected
    assert "m5-test-extra" in loaded[1]["modules"]


def test_policy_version_is_independent_of_file_paths() -> None:
    a = policy_version_of([{"id": "/policies/authz.rego", "raw": "package x"}])
    b = policy_version_of([{"id": "policies/warden/authz.rego", "raw": "package x"}])
    c = policy_version_of([{"id": "/policies/authz.rego", "raw": "package y"}])
    assert a.version == b.version != c.version
    assert a.version.startswith("sha256:") and len(a.version) == len("sha256:") + 12


def test_the_signer_used_by_tests_verifies(db: PgDatabase) -> None:
    """Guards the OK assertions above: the report uses the same signer as the writer."""
    client = demo_period(db)
    assert client.app.state.deps.signer is SIGNER  # type: ignore[attr-defined]
