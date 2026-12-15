"""warden-core HTTP API. Handlers stay thin; logic lives in warden_core.services."""

from __future__ import annotations

import hmac
import time
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any

import httpx
import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from opentelemetry import context, propagate
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware
from warden_common.settings import Settings
from warden_common.telemetry import setup_tracing

from warden_core.audit import AuditWriter, OpenBaoTransitSigner, Signer, SigningError
from warden_core.auth import AuthError, TokenVerifier, UserIdentity, bearer
from warden_core.console.routes import router as console_router
from warden_core.services import reports
from warden_core.services.delegation import ChainSigner
from warden_core.services.gateway import Gateway
from warden_core.services.guardrails import DefaultGuardrails, Guardrails
from warden_core.services.killswitch import (
    IdentityAdmin,
    IdentityUnavailable,
    KeycloakAdmin,
    KillSwitch,
    OpenBaoTokenRevoker,
    SecretRevoker,
)
from warden_core.services.metrics import CONTENT_TYPE, Metrics
from warden_core.services.model_calls import ModelCallEvent, record_model_call
from warden_core.services.policy import OpaClient, PolicyEngine
from warden_core.services.registry import Agent, Registry, RegistryError

ADMIN_ROLE = "governance_admin"


@dataclass
class Deps:
    verifier: TokenVerifier
    registry: Registry
    gateway: Gateway
    killswitch: KillSwitch
    audit: AuditWriter
    metrics: Metrics
    settings: Settings
    signer: Signer
    dsn: str
    oidc_http: httpx.Client


def build_deps(
    settings: Settings,
    *,
    signer: Signer | None = None,
    verifier: TokenVerifier | None = None,
    policy: PolicyEngine | None = None,
    guardrails: Guardrails | None = None,
    runner: httpx.Client | None = None,
    oidc_http: httpx.Client | None = None,
    identity_admin: IdentityAdmin | None = None,
    secret_revoker: SecretRevoker | None = None,
) -> Deps:
    signer = signer or OpenBaoTransitSigner(
        settings.openbao_addr, settings.openbao_dev_root_token, settings.warden_audit_signing_key
    )
    metrics = Metrics(settings.warden_app_db_url)
    audit = AuditWriter(settings.warden_app_db_url, signer, on_append=metrics.on_audit)
    registry = Registry(settings.warden_app_db_url, audit)
    gateway = Gateway(
        registry=registry,
        policy=policy or OpaClient(settings.opa_url, settings.opa_timeout_seconds),
        guardrails=guardrails or DefaultGuardrails.from_sample_data(Path(settings.sample_data_dir)),
        audit=audit,
        runner=runner or httpx.Client(base_url=settings.tool_runner_url, timeout=10),
        exec_secret=settings.tool_exec_secret,
        internal_domains=settings.internal_domains,
        dsn=settings.warden_app_db_url,
        approval_ttl=timedelta(minutes=settings.approval_ttl_minutes),
        chains=ChainSigner(settings.chain_secret),
    )
    admin_http = httpx.Client(timeout=3)
    killswitch = KillSwitch(
        registry=registry,
        audit=audit,
        pending=gateway,
        identity=identity_admin
        or KeycloakAdmin(
            settings.oidc_internal_base,
            settings.keycloak_admin_client_id,
            settings.keycloak_admin_client_secret,
            http=admin_http,
        ),
        secrets=secret_revoker
        or OpenBaoTokenRevoker(
            settings.openbao_addr, settings.openbao_dev_root_token, http=admin_http
        ),
    )
    verifier = verifier or TokenVerifier.from_jwks_url(
        issuer=settings.warden_oidc_issuer,
        audience=settings.warden_oidc_audience,
        jwks_url=settings.warden_oidc_jwks_url,
    )
    return Deps(
        verifier=verifier,
        registry=registry,
        gateway=gateway,
        killswitch=killswitch,
        audit=audit,
        metrics=metrics,
        settings=settings,
        signer=signer,
        dsn=settings.warden_app_db_url,
        oidc_http=oidc_http or httpx.Client(timeout=10),
    )


class ProposeBody(BaseModel):
    tool: str = Field(min_length=1, max_length=64)
    params: dict[str, Any]


class DelegationBody(BaseModel):
    to_agent: str = Field(min_length=1, max_length=64)


class AgentBody(BaseModel):
    id: str
    display_name: str
    owner_sub: str
    purpose: str
    risk_level: str
    allowed_tools: list[str]
    keycloak_client_id: str
    status: str = "draft"


class RejectBody(BaseModel):
    note: str = Field(min_length=3, max_length=500)


class TransitionBody(BaseModel):
    to: str
    reason: str = Field(min_length=3, max_length=500)


class SuspendBody(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


def get_deps(request: Request) -> Deps:
    d: Deps = request.app.state.deps
    return d


DepsDep = Annotated[Deps, Depends(get_deps)]


def require_admin(
    d: DepsDep, authorization: Annotated[str | None, Header()] = None
) -> UserIdentity:
    user = d.verifier.user(bearer(authorization))
    if ADMIN_ROLE not in user.roles:
        raise HTTPException(403, "governance_admin role required")
    return user


AdminDep = Annotated[UserIdentity, Depends(require_admin)]


def require_user(d: DepsDep, authorization: Annotated[str | None, Header()] = None) -> UserIdentity:
    return d.verifier.user(bearer(authorization))


UserDep = Annotated[UserIdentity, Depends(require_user)]

REPORT_ROLES = {"auditor", ADMIN_ROLE}


def require_report_reader(
    d: DepsDep, authorization: Annotated[str | None, Header()] = None
) -> UserIdentity:
    user = d.verifier.user(bearer(authorization))
    if not REPORT_ROLES & set(user.roles):
        raise HTTPException(403, "auditor or governance_admin role required")
    return user


ReportReaderDep = Annotated[UserIdentity, Depends(require_report_reader)]


def create_app(deps: Deps | None = None) -> FastAPI:
    setup_tracing("warden-core")
    app = FastAPI(title="Warden core", version="0.4.0")
    app.state.deps = deps or build_deps(Settings())
    app.add_middleware(
        SessionMiddleware,
        secret_key=app.state.deps.settings.console_session_secret,
        session_cookie="warden_console",
        same_site="lax",
        max_age=8 * 3600,
    )
    app.include_router(console_router)

    @app.middleware("http")
    async def _join_caller_trace(request: Request, call_next: Any) -> Response:
        # W3C traceparent from the caller (agent-runtime): the gateway's spans and audit
        # rows share the agent task's trace id. Trace ids correlate; they prove nothing.
        token = context.attach(propagate.extract(dict(request.headers)))
        try:
            response: Response = await call_next(request)
            return response
        finally:
            context.detach(token)

    @app.exception_handler(AuthError)
    def _auth_error(_: Request, exc: AuthError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=401)

    @app.exception_handler(IdentityUnavailable)
    def _identity_down(_: Request, exc: IdentityUnavailable) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=502)

    @app.exception_handler(SigningError)
    @app.exception_handler(psycopg.Error)
    def _unavailable(_: Request, exc: Exception) -> JSONResponse:
        # Audit or registry unavailable: nothing may run (fail closed).
        return JSONResponse(
            {"detail": "audit or registry unavailable; action denied", "decision": "deny"},
            status_code=503,
        )

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    # -- Action Gateway (agent-facing) --------------------------------------------------

    @app.post("/v1/actions/propose")
    def propose(
        body: ProposeBody,
        d: DepsDep,
        authorization: Annotated[str | None, Header()] = None,
        x_warden_user_token: Annotated[str | None, Header()] = None,
        x_warden_chain: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        client_id = d.verifier.agent_client_id(bearer(authorization))
        if not x_warden_user_token:
            raise AuthError("missing X-Warden-User-Token")
        user = d.verifier.user(x_warden_user_token)
        started = time.perf_counter()
        result = d.gateway.propose(
            agent_client_id=client_id,
            user=user,
            tool_name=body.tool,
            params=body.params,
            delegation=x_warden_chain,
        )
        d.metrics.propose_seconds.labels(str(result.status_code)).observe(
            time.perf_counter() - started
        )
        return JSONResponse(result.body, status_code=result.status_code)

    @app.post("/v1/delegations")
    def delegate(
        body: DelegationBody,
        d: DepsDep,
        authorization: Annotated[str | None, Header()] = None,
        x_warden_user_token: Annotated[str | None, Header()] = None,
        x_warden_chain: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        """An agent hands part of the user's task to another agent (ARCHITECTURE 4.4)."""
        client_id = d.verifier.agent_client_id(bearer(authorization))
        if not x_warden_user_token:
            raise AuthError("missing X-Warden-User-Token")
        user = d.verifier.user(x_warden_user_token)
        result = d.gateway.grant_delegation(
            agent_client_id=client_id, user=user, to_agent=body.to_agent, upstream=x_warden_chain
        )
        return JSONResponse(result.body, status_code=result.status_code)

    @app.get("/v1/actions/{action_id}")
    def action_status(
        action_id: str, d: DepsDep, authorization: Annotated[str | None, Header()] = None
    ) -> JSONResponse:
        client_id = d.verifier.agent_client_id(bearer(authorization))
        result = d.gateway.action_status(action_id, client_id)
        return JSONResponse(result.body, status_code=result.status_code)

    # -- Compliance report (ARCHITECTURE 12) ---------------------------------------------

    @app.get("/v1/reports/compliance")
    def compliance_report(
        d: DepsDep,
        _: ReportReaderDep,
        start: Annotated[str | None, Query(alias="from")] = None,
        end: Annotated[str | None, Query(alias="to")] = None,
        fmt: Annotated[str, Query(alias="format", pattern="^(md|html|pdf)$")] = "md",
    ) -> Response:
        """Evidence for a period (default: the last 30 days). Dates as YYYY-MM-DD."""
        try:
            period = reports.parse_period(start, end)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        report = reports.generate(
            d.dsn, d.signer, *period, tool_runner_runtime=d.settings.tool_runner_runtime
        )
        content, media, ext = reports.render(report, fmt)
        name = f"warden-compliance-{period[0]:%Y%m%d}-{period[1]:%Y%m%d}.{ext}"
        disposition = "inline" if fmt == "html" else f'attachment; filename="{name}"'
        return Response(content, media_type=media, headers={"Content-Disposition": disposition})

    # -- Metrics -------------------------------------------------------------------------

    @app.get("/metrics", include_in_schema=False)
    def metrics(d: DepsDep) -> Response:
        """Prometheus scrape. Aggregates only, no personal data (see services/metrics.py)."""
        return Response(d.metrics.render(), media_type=CONTENT_TYPE)

    # -- Model gateway ------------------------------------------------------------------

    @app.post("/v1/audit/model-calls", status_code=201)
    def model_call(
        body: ModelCallEvent,
        d: DepsDep,
        x_warden_model_gateway_key: Annotated[str | None, Header()] = None,
    ) -> dict[str, str]:
        expected = d.settings.model_gateway_secret
        given = x_warden_model_gateway_key or ""
        if not expected or not hmac.compare_digest(given.encode(), expected.encode()):
            raise AuthError("model-gateway key required")
        record_model_call(d.audit, d.registry, body)
        return {"status": "recorded"}

    # -- Approvals (humans) -------------------------------------------------------------

    @app.get("/v1/approvals")
    def approvals(d: DepsDep, user: UserDep, status: str = "pending") -> list[dict[str, Any]]:
        # Approvers see the parameter values they decide on; others see nothing.
        return [a for a in d.gateway.pending(status) if a["required_role"] in user.roles]

    @app.post("/v1/approvals/{approval_id}/approve")
    def approve(approval_id: str, d: DepsDep, user: UserDep) -> JSONResponse:
        result = d.gateway.approve(approval_id, user)
        return JSONResponse(result.body, status_code=result.status_code)

    @app.post("/v1/approvals/{approval_id}/reject")
    def reject(approval_id: str, body: RejectBody, d: DepsDep, user: UserDep) -> JSONResponse:
        result = d.gateway.reject(approval_id, user, body.note)
        return JSONResponse(result.body, status_code=result.status_code)

    # -- Control API (governance) -------------------------------------------------------

    @app.get("/v1/admin/agents")
    def list_agents(d: DepsDep, _: AdminDep) -> list[dict[str, Any]]:
        return [a.to_dict() for a in d.registry.agents()]

    @app.post("/v1/admin/agents", status_code=201)
    def register_agent(body: AgentBody, d: DepsDep, user: AdminDep) -> dict[str, Any]:
        try:
            agent = d.registry.register(Agent(**body.model_dump()), actor_sub=user.username)
        except RegistryError as exc:
            raise HTTPException(409, str(exc)) from exc
        return agent.to_dict()

    @app.post("/v1/admin/agents/{agent_id}/transition")
    def transition(
        agent_id: str, body: TransitionBody, d: DepsDep, user: AdminDep
    ) -> dict[str, Any]:
        try:
            result = d.killswitch.transition(
                agent_id, body.to, actor_sub=user.username, reason=body.reason
            )
        except RegistryError as exc:
            raise HTTPException(409, str(exc)) from exc
        # The agent's fields as before (M2 contract), plus what the kill switch did.
        return {**result["agent"], "steps": result["steps"]}

    @app.post("/v1/agents/{agent_id}/suspend")
    def suspend(agent_id: str, body: SuspendBody, d: DepsDep, user: AdminDep) -> dict[str, Any]:
        """Kill switch (ARCHITECTURE 4.3)."""
        try:
            return d.killswitch.suspend(
                agent_id, actor_sub=user.username, reason=body.reason
            ).to_dict()
        except RegistryError as exc:
            raise HTTPException(409, str(exc)) from exc

    return app


def app_factory() -> FastAPI:
    """uvicorn entry point: uvicorn --factory warden_core.api.app:app_factory"""
    return create_app()
