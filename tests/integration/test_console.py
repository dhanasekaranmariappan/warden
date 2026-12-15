"""Console: PKCE login, approving from the browser, CSRF and role checks."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner
from tool_runner.app import create_app as create_runner
from tool_runner.tools import Tools
from warden_common.settings import Settings
from warden_core.api.app import build_deps, create_app
from warden_core.auth import TokenVerifier
from warden_core.services.policy import OpaClient

from .conftest import FakeBao, FakeKeycloak, PgDatabase
from .test_approvals import EMAIL_TO_PARTNER, ROOT, Outbox, needs_opa
from .test_gateway import (
    ISSUER,
    OPA_URL,
    SECRET,
    SIGNER,
    _StaticKeys,
    agent_token,
    propose,
    user_token,
)

pytestmark = pytest.mark.integration

SESSION_SECRET = "test-console-session-secret-0123456789"
MARKO = user_token("marko", "manager")
OLLI = user_token("olli", "auditor")
ANITA = user_token("anita", "analyst")
SARA = user_token("sara", "governance_admin")
FINANCE = agent_token("agent-finance-assistant")


def make(db: PgDatabase, token_endpoint: Any = None) -> tuple[TestClient, Outbox]:
    outbox = Outbox()
    tools = Tools(ROOT / "sample-data/docs", ROOT / "sample-data/customers.sql", mailer=outbox)
    settings = Settings(
        warden_app_db_url=db.app_dsn,
        tool_exec_secret=SECRET,
        console_session_secret=SESSION_SECRET,
    )
    deps = build_deps(
        settings,
        signer=SIGNER,
        verifier=TokenVerifier(issuer=ISSUER, audience="warden-core", keys=_StaticKeys()),
        policy=OpaClient(OPA_URL or "http://127.0.0.1:9"),
        runner=TestClient(create_runner(secret=SECRET, tools=tools)),
        oidc_http=httpx.Client(transport=httpx.MockTransport(token_endpoint))
        if token_endpoint
        else None,
        identity_admin=FakeKeycloak(),
        secret_revoker=FakeBao(),
    )
    return TestClient(create_app(deps), follow_redirects=False), outbox


def login_as(client: TestClient, token: str, csrf: str = "csrf-1") -> None:
    """Forge the signed session cookie the console would set after a real login."""
    data = base64.b64encode(json.dumps({"token": token, "csrf": csrf}).encode())
    client.cookies.set("warden_console", TimestampSigner(SESSION_SECRET).sign(data).decode())


def test_login_redirects_to_keycloak_with_pkce(db: PgDatabase) -> None:
    client, _ = make(db)
    r = client.get("/console/login")
    assert r.status_code == 303
    url = urlparse(r.headers["location"])
    q = parse_qs(url.query)
    assert url.path.endswith("/protocol/openid-connect/auth")
    assert q["client_id"] == ["warden-console"] and q["code_challenge_method"] == ["S256"]
    assert len(q["code_challenge"][0]) == 43 and q["state"][0]


def test_callback_exchanges_the_code_with_the_pkce_verifier(db: PgDatabase) -> None:
    seen: dict[str, str] = {}

    def token_endpoint(request: httpx.Request) -> httpx.Response:
        seen.update({k: v[0] for k, v in parse_qs(request.content.decode()).items()})
        return httpx.Response(200, json={"access_token": MARKO})

    client, _ = make(db, token_endpoint)
    q = parse_qs(urlparse(client.get("/console/login").headers["location"]).query)
    r = client.get(f"/console/callback?code=abc&state={q['state'][0]}")
    assert r.status_code == 303 and r.headers["location"] == "/console/approvals"
    challenge = base64.urlsafe_b64encode(hashlib.sha256(seen["code_verifier"].encode()).digest())
    assert challenge.rstrip(b"=").decode() == q["code_challenge"][0]
    assert client.get("/console/approvals").status_code == 200


def test_callback_rejects_a_wrong_state(db: PgDatabase) -> None:
    client, _ = make(db, lambda r: httpx.Response(200, json={"access_token": MARKO}))
    client.get("/console/login")
    assert client.get("/console/callback?code=abc&state=forged").status_code == 400


def test_pages_need_login_and_a_console_role(db: PgDatabase) -> None:
    client, _ = make(db)
    assert client.get("/console/approvals").headers["location"] == "/console/login"
    login_as(client, ANITA)
    assert client.get("/console/approvals").status_code == 403  # analysts don't use the console


@needs_opa
def test_manager_approves_in_the_console_and_the_mail_goes_out(db: PgDatabase) -> None:
    client, outbox = make(db)
    body = propose(client, FINANCE, ANITA, "send_email", EMAIL_TO_PARTNER).json()
    login_as(client, MARKO)
    page = client.get("/console/approvals").text
    assert "partner@example.org" in page and "personal data leaving the organisation" in page

    url = f"/console/approvals/{body['approval_id']}/approve"
    assert client.post(url).status_code == 403  # no CSRF header
    r = client.post(url, headers={"X-CSRF-Token": "csrf-1"})
    assert r.status_code == 200 and "approved" in r.text
    assert len(outbox.sent) == 1


def test_governance_admin_suspends_from_the_console(db: PgDatabase) -> None:
    client, _ = make(db)
    login_as(client, MARKO)
    r = client.post(
        "/console/agents/finance-assistant/suspended", headers={"X-CSRF-Token": "csrf-1"}
    )
    assert r.status_code == 403  # managers approve; only governance admins suspend
    login_as(client, SARA)
    r = client.post(
        "/console/agents/finance-assistant/suspended", headers={"X-CSRF-Token": "csrf-1"}
    )
    assert r.status_code == 200 and ">suspended<" in r.text


def test_activity_trace_and_audit_verify_pages(db: PgDatabase) -> None:
    client, _ = make(db)
    login_as(client, SARA)
    client.post("/console/agents/research-assistant/suspended", headers={"X-CSRF-Token": "csrf-1"})
    assert "AGENT_SUSPENDED" in client.get("/console/activity").text
    r = client.post("/console/audit/verify", headers={"X-CSRF-Token": "csrf-1"})
    assert r.status_code == 200 and "intact" in r.text


def test_auditor_downloads_the_compliance_report_from_the_console(db: PgDatabase) -> None:
    client, _ = make(db)
    login_as(client, OLLI)
    page = client.get("/console/reports").text
    assert "Generate" in page and 'name="fmt"' in page
    r = client.get("/console/reports/compliance", params={"fmt": "pdf"})
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    r = client.get("/console/reports/compliance", params={"fmt": "html"})
    assert "Audit chain:</strong> <strong>OK" in r.text

    login_as(client, MARKO)  # managers approve; they don't get compliance reports
    assert "available to auditors" in client.get("/console/reports").text
    assert client.get("/console/reports/compliance").status_code == 403
