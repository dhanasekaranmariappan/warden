"""Tool runner HTTP API (ARCHITECTURE 3.4).

Runs nothing without a valid per-execution token from warden-core, bound to the
action id, the tool and the exact parameters. Lives on the internal exec network.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, Header, HTTPException, Request
from opentelemetry import propagate, trace
from pydantic import BaseModel
from warden_common import exec_token
from warden_common.hashing import params_sha256
from warden_common.settings import Settings
from warden_common.telemetry import setup_tracing

from tool_runner.tools import NotImplementedTool, ToolError, Tools, smtp_mailer

tracer = trace.get_tracer("warden.tool_runner")
ROOT = Path(__file__).resolve().parents[2]


class ExecuteBody(BaseModel):
    action_id: str
    tool: str
    params: dict[str, Any]


def create_app(secret: str | None = None, tools: Tools | None = None) -> FastAPI:
    setup_tracing("tool-runner")
    settings = Settings()
    secret = secret or settings.tool_exec_secret
    data = Path(os.environ.get("WARDEN_SAMPLE_DATA", ROOT / "sample-data"))
    tools = tools or Tools(
        data / "docs",
        data / "customers.sql",
        mailer=smtp_mailer(settings.smtp_host, settings.smtp_port),
        mail_from=settings.mail_from,
    )
    app = FastAPI(title="Warden tool runner", version="0.2.0")

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/execute")
    def execute(
        body: ExecuteBody,
        request: Request,
        x_warden_exec_token: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        ctx = propagate.extract(dict(request.headers))
        with tracer.start_as_current_span("runner.execute", context=ctx) as span:
            span.set_attribute("warden.tool", body.tool)
            if not x_warden_exec_token:
                raise HTTPException(401, "execution token required")
            try:
                exec_token.verify(
                    secret,
                    x_warden_exec_token,
                    action_id=body.action_id,
                    tool=body.tool,
                    params_sha256=params_sha256(body.params),
                )
            except exec_token.ExecTokenError as exc:
                raise HTTPException(401, str(exc)) from exc
            try:
                result = tools.run(body.tool, body.params)
            except NotImplementedTool as exc:
                raise HTTPException(501, str(exc)) from exc
            except ToolError as exc:
                raise HTTPException(400, str(exc)) from exc
            except OSError as exc:  # e.g. mail server unreachable
                raise HTTPException(502, f"tool backend unavailable: {type(exc).__name__}") from exc
            return {"action_id": body.action_id, "result": result}

    return app


def app_factory() -> FastAPI:
    """uvicorn entry point: uvicorn --factory tool_runner.app:app_factory"""
    return create_app()
