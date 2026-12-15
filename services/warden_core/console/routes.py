"""Console: server-rendered pages (Jinja2 + HTMX) on top of the same services as the API.

Login is OIDC Authorization Code + PKCE against Keycloak (client `warden-console`).
The access token lives in a signed session cookie; every page re-validates it.
State-changing requests need the session's CSRF token in the X-CSRF-Token header
(HTMX sends it from <body hx-headers=...>).
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import httpx
import psycopg
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from psycopg.rows import dict_row

from warden_core.audit import verify_chain
from warden_core.auth import AuthError, UserIdentity

CONSOLE_ROLES = {"manager", "governance_admin", "auditor"}
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
router = APIRouter(prefix="/console", include_in_schema=False)


def _deps(request: Request) -> Any:
    return request.app.state.deps


def _user(request: Request) -> UserIdentity | None:
    token = request.session.get("token")
    if not token:
        return None
    try:
        user: UserIdentity = _deps(request).verifier.user(token)
    except AuthError:
        request.session.clear()
        return None
    return user


def _render(request: Request, name: str, user: UserIdentity, **ctx: Any) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        name,
        {"user": user, "csrf": request.session.get("csrf", ""), "page": name, **ctx},
    )


def _guard(request: Request) -> UserIdentity | Response:
    user = _user(request)
    if user is None:
        return RedirectResponse("/console/login", status_code=303)
    if not CONSOLE_ROLES & set(user.roles):
        return HTMLResponse("The console is for managers, governance admins and auditors.", 403)
    return user


def _csrf_ok(request: Request) -> bool:
    expected = str(request.session.get("csrf") or "")
    sent = request.headers.get("x-csrf-token") or ""
    return bool(expected) and secrets.compare_digest(expected, sent)


# -- login -------------------------------------------------------------------------------


@router.get("/login")
def login(request: Request) -> RedirectResponse:
    s = _deps(request).settings
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    state = secrets.token_urlsafe(16)
    request.session.update({"pkce": verifier, "state": state})
    query = urlencode(
        {
            "client_id": s.console_client_id,
            "response_type": "code",
            "scope": "openid",
            "redirect_uri": f"{s.console_base_url}/console/callback",
            "state": state,
            "code_challenge": challenge.decode(),
            "code_challenge_method": "S256",
        }
    )
    return RedirectResponse(f"{s.oidc_browser_base}/protocol/openid-connect/auth?{query}", 303)


@router.get("/callback")
def callback(request: Request, code: str = "", state: str = "") -> Response:
    d = _deps(request)
    s = d.settings
    expected_state = str(request.session.pop("state", "") or "")
    verifier = request.session.pop("pkce", None)
    if not code or not expected_state or not secrets.compare_digest(state, expected_state):
        return HTMLResponse("Login failed: invalid state. Try again.", 400)
    try:
        resp = d.oidc_http.post(
            f"{s.oidc_internal_base}/protocol/openid-connect/token",
            data={
                "grant_type": "authorization_code",
                "client_id": s.console_client_id,
                "code": code,
                "redirect_uri": f"{s.console_base_url}/console/callback",
                "code_verifier": verifier,
            },
        )
        resp.raise_for_status()
        token = str(resp.json()["access_token"])
        d.verifier.user(token)
    except (httpx.HTTPError, KeyError, AuthError):
        return HTMLResponse("Login failed. Try again.", 400)
    request.session.update({"token": token, "csrf": secrets.token_urlsafe(24)})
    return RedirectResponse("/console/approvals", 303)


@router.get("/logout")
def logout(request: Request) -> RedirectResponse:
    request.session.clear()
    return RedirectResponse("/console/login", 303)


# -- pages -------------------------------------------------------------------------------


@router.get("")
def home() -> RedirectResponse:
    return RedirectResponse("/console/approvals", 303)


@router.get("/approvals")
def approvals_page(request: Request) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    items = [a for a in _deps(request).gateway.pending() if a["required_role"] in user.roles]
    return _render(request, "approvals.html", user, items=items)


@router.post("/approvals/{approval_id}/{verb}")
def decide(request: Request, approval_id: str, verb: str) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    if not _csrf_ok(request) or verb not in {"approve", "reject"}:
        return HTMLResponse("Request refused.", 403)
    gw = _deps(request).gateway
    if verb == "approve":
        result = gw.approve(approval_id, user)
    else:
        result = gw.reject(approval_id, user, "rejected in console")
    reasons = "; ".join(result.body.get("decision", {}).get("reasons", [])) or result.body.get(
        "detail", ""
    )
    outcome = {200: f"{verb}d", 403: "refused", 404: "not found", 409: "already decided"}
    return _render(
        request,
        "_decided.html",
        user,
        approval_id=approval_id,
        outcome=outcome.get(result.status_code, f"error {result.status_code}"),
        ok=result.status_code == 200,
        reasons=reasons,
    )


@router.get("/agents")
def agents_page(request: Request) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    return _render(request, "agents.html", user, agents=_deps(request).registry.agents())


@router.post("/agents/{agent_id}/{to}")
def agent_transition(request: Request, agent_id: str, to: str) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    if not _csrf_ok(request) or "governance_admin" not in user.roles:
        return HTMLResponse("Request refused.", 403)
    from warden_core.services.killswitch import IdentityUnavailable
    from warden_core.services.registry import RegistryError

    try:
        _deps(request).killswitch.transition(
            agent_id, to, actor_sub=user.username, reason="changed in console"
        )
    except RegistryError as exc:
        return HTMLResponse(str(exc), 409)
    except IdentityUnavailable as exc:
        return HTMLResponse(str(exc), 502)
    return _render(request, "agents.html", user, agents=_deps(request).registry.agents())


def _audit_rows(dsn: str, where: str = "", params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    with psycopg.connect(dsn, row_factory=dict_row) as conn:
        return conn.execute(
            "SELECT seq, ts, event_type, trace_id, agent_id, actor_sub, "  # noqa: S608
            "payload->>'effect' AS effect, payload->>'tool' AS tool "
            f"FROM audit_log {where} ORDER BY seq DESC LIMIT 100",
            params,
        ).fetchall()


@router.get("/activity")
def activity(request: Request) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    return _render(request, "activity.html", user, rows=_audit_rows(_deps(request).dsn))


@router.get("/trace/{trace_id}")
def trace_page(request: Request, trace_id: str) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    d = _deps(request)
    rows = list(reversed(_audit_rows(d.dsn, "WHERE trace_id = %s", (trace_id,))))
    return _render(
        request, "trace.html", user, rows=rows, trace_id=trace_id, jaeger=d.settings.jaeger_ui_url
    )


@router.get("/reports")
def reports_page(request: Request) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    today = datetime.now(UTC).date()
    allowed = bool({"auditor", "governance_admin"} & set(user.roles))
    return _render(
        request,
        "reports.html",
        user,
        allowed=allowed,
        start=(today - timedelta(days=30)).isoformat(),
        end=today.isoformat(),
    )


@router.get("/reports/compliance")
def reports_download(
    request: Request, start: str = "", end: str = "", fmt: str = "html"
) -> Response:
    from warden_core.services import reports

    user = _guard(request)
    if isinstance(user, Response):
        return user
    if not {"auditor", "governance_admin"} & set(user.roles) or fmt not in ("md", "html", "pdf"):
        return HTMLResponse("Reports are for auditors and governance admins.", 403)
    try:
        period = reports.parse_period(start or None, end or None)
    except ValueError as exc:
        return HTMLResponse(f"Invalid period: {exc}", 422)
    d = _deps(request)
    report = reports.generate(
        d.dsn, d.signer, *period, tool_runner_runtime=d.settings.tool_runner_runtime
    )
    content, media, ext = reports.render(report, fmt)
    name = f"warden-compliance-{period[0]:%Y%m%d}-{period[1]:%Y%m%d}.{ext}"
    disposition = "inline" if fmt == "html" else f'attachment; filename="{name}"'
    return Response(content, media_type=media, headers={"Content-Disposition": disposition})


@router.get("/audit")
def audit_page(request: Request) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    return _render(request, "audit.html", user, result=None)


@router.post("/audit/verify")
def audit_verify(request: Request) -> Response:
    user = _guard(request)
    if isinstance(user, Response):
        return user
    if not _csrf_ok(request):
        return HTMLResponse("Request refused.", 403)
    d = _deps(request)
    result = verify_chain(d.dsn, d.signer, Path("exports/checkpoints.jsonl"))
    return _render(request, "_verify_result.html", user, result=result)
