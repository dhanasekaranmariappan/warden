"""The LiteLLM callback sends metadata only: never prompt or completion text."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
from model_gateway.warden_callback import WardenAuditLogger, model_call_event

PROMPT = [{"role": "user", "content": "Email Aino Virtanen's address to partner@example.org"}]
KWARGS: dict[str, Any] = {
    "model": "ollama_chat/qwen2.5:7b-instruct",
    "messages": PROMPT,
    "litellm_params": {
        "metadata": {"warden_agent_id": "finance-assistant", "warden_trace_id": "ab" * 16}
    },
}
T0 = datetime(2026, 12, 14, 10, 0, 0)


def _response(content: str = "Sure, drafting it now.") -> Any:
    message = SimpleNamespace(model_dump=lambda: {"role": "assistant", "content": content})
    return SimpleNamespace(
        choices=[SimpleNamespace(message=message)],
        usage=SimpleNamespace(prompt_tokens=42, completion_tokens=7),
    )


def test_event_has_hashes_counts_and_ids_only() -> None:
    event = model_call_event(KWARGS, _response(), T0, T0 + timedelta(milliseconds=850))
    assert event["agent_id"] == "finance-assistant"
    assert event["trace_id"] == "ab" * 16
    assert event["prompt_tokens"] == 42 and event["completion_tokens"] == 7
    assert event["latency_ms"] == 850
    assert len(event["prompt_sha256"]) == 64 and len(event["completion_sha256"]) == 64
    text = json.dumps(event)
    for secret in ("Aino", "partner@example.org", "drafting"):
        assert secret not in text


def test_malformed_ids_are_dropped_not_trusted() -> None:
    kwargs = {
        **KWARGS,
        "litellm_params": {
            "metadata": {"warden_agent_id": "Robert'); DROP", "warden_trace_id": "nope"}
        },
    }
    event = model_call_event(kwargs, _response(), T0, T0)
    assert event["agent_id"] is None and event["trace_id"] is None


def test_failures_are_reported_with_the_error_type_only() -> None:
    event = model_call_event(KWARGS, None, 0.0, 1.5, error="Timeout")
    assert event["status"] == "failure" and event["error_type"] == "Timeout"
    assert event["completion_sha256"] is None and event["latency_ms"] == 1500


def test_sending_never_raises_when_warden_core_is_down() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    logger = WardenAuditLogger("http://warden-core:8000", "k")
    logger._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    assert asyncio.run(logger.send({"model": "x"})) is False


def test_sending_posts_to_core_with_the_gateway_key() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(201, json={"status": "recorded"})

    logger = WardenAuditLogger("http://warden-core:8000/", "the-key")
    logger._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    asyncio.run(logger.async_log_success_event(KWARGS, _response(), T0, T0))
    assert seen[0].url.path == "/v1/audit/model-calls"
    assert seen[0].headers["X-Warden-Model-Gateway-Key"] == "the-key"
