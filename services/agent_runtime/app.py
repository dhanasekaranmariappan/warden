"""agent-runtime HTTP API: start a task for a user, watch it run.

    POST /v1/tasks   {"agent_id": "finance-assistant", "prompt": "...", "model": "local"}
                     header X-Warden-User-Token: the user's access token
    GET  /v1/tasks/{id}

The user's token is not checked here: the runtime only forwards it, and the Action
Gateway validates it on every proposal. Lives in the untrusted agent zone (agent_net).
"""

from __future__ import annotations

from typing import Annotated, Any

import httpx
import jwt
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from warden_common.telemetry import setup_tracing

from agent_runtime.agents import AGENTS, AgentSpec
from agent_runtime.client import AgentCredentials, WardenToolClient
from agent_runtime.llm import ChatModel, DemoChatModel, GatewayChatModel
from agent_runtime.runtime import TaskRunner


class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    warden_core_url: str = "http://localhost:8000"
    keycloak_token_url: str = "http://localhost:8080/realms/warden/protocol/openid-connect/token"  # noqa: S105
    agent_finance_secret: str = "change-me-dev-finance"  # noqa: S105  (dev only)
    agent_research_secret: str = "change-me-dev-research"  # noqa: S105  (dev only)
    model_gateway_url: str = "http://localhost:4000"
    litellm_master_key: str = "sk-change-me-dev-litellm"  # noqa: S105  (dev only)
    default_model: str = "local"
    approval_wait_seconds: float = 1800.0


class TaskBody(BaseModel):
    agent_id: str = Field(min_length=1, max_length=64)
    prompt: str = Field(min_length=1, max_length=4000)
    model: str | None = Field(default=None, pattern=r"^(local|local-small|cloud|scripted)$")


def build_runner(s: RuntimeSettings) -> TaskRunner:
    http = httpx.Client(timeout=30)
    llm_http = httpx.Client(timeout=180)
    secrets = {
        "agent-finance-assistant": s.agent_finance_secret,
        "agent-research-assistant": s.agent_research_secret,
    }
    creds = {
        cid: AgentCredentials(s.keycloak_token_url, cid, sec, http) for cid, sec in secrets.items()
    }

    def clients(spec: AgentSpec, user_token: str, chain: str | None) -> WardenToolClient:
        return WardenToolClient(
            s.warden_core_url, creds[spec.client_id], user_token, http=http, chain=chain
        )

    def llms(model: str, agent_id: str) -> ChatModel:
        if model == "scripted":
            return DemoChatModel()
        return GatewayChatModel(s.model_gateway_url, s.litellm_master_key, model, http=llm_http)

    return TaskRunner(clients=clients, llms=llms, approval_wait_seconds=s.approval_wait_seconds)


def create_app(
    settings: RuntimeSettings | None = None, runner: TaskRunner | None = None
) -> FastAPI:
    setup_tracing("agent-runtime")
    s = settings or RuntimeSettings()
    tasks = runner or build_runner(s)
    app = FastAPI(title="Warden agent runtime", version="0.4.0")

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "agents": sorted(AGENTS)}

    @app.post("/v1/tasks", status_code=202)
    def start(
        body: TaskBody, x_warden_user_token: Annotated[str | None, Header()] = None
    ) -> dict[str, Any]:
        if not x_warden_user_token:
            raise HTTPException(401, "X-Warden-User-Token required")
        if body.agent_id not in AGENTS:
            raise HTTPException(404, "unknown agent")
        try:  # display name for the prompt only; the gateway does the real validation
            claims = jwt.decode(x_warden_user_token, options={"verify_signature": False})
        except jwt.PyJWTError as exc:
            raise HTTPException(401, "malformed user token") from exc
        task = tasks.start(
            body.agent_id,
            body.prompt,
            x_warden_user_token,
            username=str(claims.get("preferred_username", "the user"))[:64],
            model=body.model or s.default_model,
        )
        return task.to_dict()

    @app.get("/v1/tasks/{task_id}")
    def get(task_id: str) -> dict[str, Any]:
        task = tasks.get(task_id)
        if task is None:
            raise HTTPException(404, "no such task")
        return task.to_dict()

    return app


def app_factory() -> FastAPI:
    """uvicorn --factory agent_runtime.app:app_factory"""
    return create_app()
