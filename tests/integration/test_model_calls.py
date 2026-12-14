"""M4: model-gateway -> warden-core MODEL_CALL events."""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace
from typing import Any

import psycopg
import pytest
from fastapi.testclient import TestClient
from model_gateway.warden_callback import model_call_event

from .conftest import PgDatabase
from .test_killswitch import make

pytestmark = pytest.mark.integration

KEY = "change-me-dev-model-gateway-secret"  # Settings default


def _event(**overrides: Any) -> dict[str, Any]:
    kwargs = {
        "model": "ollama_chat/qwen2.5:7b-instruct",
        "messages": [{"role": "user", "content": "hi"}],
        "litellm_params": {
            "metadata": {"warden_agent_id": "finance-assistant", "warden_trace_id": "cd" * 16}
        },
    }
    resp = SimpleNamespace(choices=[], usage=SimpleNamespace(prompt_tokens=3, completion_tokens=1))
    t = datetime(2026, 12, 14)
    return {**model_call_event(kwargs, resp, t, t), **overrides}


def post(client: TestClient, body: dict[str, Any], key: str | None = KEY) -> Any:
    headers = {"X-Warden-Model-Gateway-Key": key} if key else {}
    return client.post("/v1/audit/model-calls", json=body, headers=headers)


def test_model_call_lands_in_the_audit_log(db: PgDatabase) -> None:
    client = make(db)
    assert post(client, _event()).status_code == 201
    with psycopg.connect(db.app_dsn) as conn:
        row = conn.execute(
            "SELECT agent_id, trace_id, actor_sub, payload FROM audit_log "
            "WHERE event_type = 'MODEL_CALL'"
        ).fetchone()
    assert row is not None
    agent_id, trace_id, actor, payload = row
    assert (agent_id, trace_id, actor) == ("finance-assistant", "cd" * 16, "model-gateway")
    assert payload["agent_registered"] is True and payload["prompt_tokens"] == 3


def test_unknown_agents_are_recorded_but_not_attributed(db: PgDatabase) -> None:
    client = make(db)
    assert post(client, _event(agent_id="ghost-agent")).status_code == 201
    with psycopg.connect(db.app_dsn) as conn:
        row = conn.execute(
            "SELECT agent_id, payload FROM audit_log WHERE event_type = 'MODEL_CALL'"
        ).fetchone()
    assert row is not None
    assert row[0] is None
    assert row[1]["reported_agent_id"] == "ghost-agent" and row[1]["agent_registered"] is False


@pytest.mark.parametrize("key", [None, "wrong-key"])
def test_the_gateway_key_is_required(db: PgDatabase, key: str | None) -> None:
    assert post(make(db), _event(), key).status_code == 401


def test_prompt_text_cannot_be_smuggled_in(db: PgDatabase) -> None:
    client = make(db)
    assert post(client, _event(prompt="Aino Virtanen, aino@example.fi")).status_code == 422
    assert post(client, _event(prompt_sha256="not a hash")).status_code == 422
    with psycopg.connect(db.app_dsn) as conn:
        count = conn.execute(
            "SELECT count(*) FROM audit_log WHERE event_type = 'MODEL_CALL'"
        ).fetchone()
    assert count == (0,)
