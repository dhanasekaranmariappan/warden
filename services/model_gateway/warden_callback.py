"""LiteLLM callback: every model call becomes a MODEL_CALL audit event (ARCHITECTURE 3.3).

Runs inside the model-gateway (LiteLLM proxy) container, loaded from config.yaml:
    litellm_settings:
      callbacks: warden_callback.proxy_handler_instance

Only METADATA leaves the gateway: model, token counts, latency, the SHA-256 of the
prompt and of the completion, the agent id and the trace id. Prompt and completion text
never do. Agents pass their id and trace id in the request body:
    {"model": "local", "messages": [...],
     "metadata": {"warden_agent_id": "finance-assistant", "warden_trace_id": "<32 hex>"}}

Kept free of Warden imports: it runs in the LiteLLM image, which only has httpx.
Sending is best effort and never blocks or fails the model call; tool calls are still
gated by the Action Gateway whatever happens here.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from datetime import datetime
from typing import Any

import httpx

try:  # pragma: no cover - only inside the LiteLLM image
    from litellm.integrations.custom_logger import CustomLogger
except ImportError:  # unit tests run without LiteLLM installed
    CustomLogger = object

log = logging.getLogger("warden.model_gateway")

_TRACE_RE = re.compile(r"^[0-9a-f]{32}$")
_AGENT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


def _sha256(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def _get(obj: Any, *path: str) -> Any:
    for key in path:
        if obj is None:
            return None
        obj = obj.get(key) if isinstance(obj, dict) else getattr(obj, key, None)
    return obj


def _ms(start: Any, end: Any) -> int:
    if isinstance(start, datetime) and isinstance(end, datetime):
        return max(0, int((end - start).total_seconds() * 1000))
    if isinstance(start, int | float) and isinstance(end, int | float):
        return max(0, int((end - start) * 1000))
    return 0


def model_call_event(
    kwargs: dict[str, Any], response: Any, start: Any, end: Any, *, error: str | None = None
) -> dict[str, Any]:
    """The metadata-only event for one call. Unknown or malformed ids are dropped."""
    metadata = _get(kwargs, "litellm_params", "metadata") or {}
    agent_id = metadata.get("warden_agent_id") or kwargs.get("user")
    trace_id = metadata.get("warden_trace_id")
    choices = _get(response, "choices") or []
    completion = _get(choices[0], "message") if choices else None
    if completion is not None and not isinstance(completion, dict):
        dump = getattr(completion, "model_dump", None)
        completion = dump() if callable(dump) else str(completion)
    event: dict[str, Any] = {
        "model": str(kwargs.get("model") or "unknown")[:200],
        "agent_id": agent_id if isinstance(agent_id, str) and _AGENT_RE.match(agent_id) else None,
        "trace_id": trace_id if isinstance(trace_id, str) and _TRACE_RE.match(trace_id) else None,
        "prompt_sha256": _sha256(kwargs.get("messages") or []),
        "completion_sha256": _sha256(completion) if completion is not None else None,
        "prompt_tokens": int(_get(response, "usage", "prompt_tokens") or 0),
        "completion_tokens": int(_get(response, "usage", "completion_tokens") or 0),
        "latency_ms": _ms(start, end),
        "status": "failure" if error else "success",
    }
    if error:
        event["error_type"] = error[:100]
    return event


class WardenAuditLogger(CustomLogger):  # type: ignore[misc]
    def __init__(self, core_url: str | None = None, secret: str | None = None) -> None:
        self._url = core_url or os.environ.get("WARDEN_CORE_URL", "http://warden-core:8000")
        self._url = self._url.rstrip("/") + "/v1/audit/model-calls"
        self._secret = secret or os.environ.get("MODEL_GATEWAY_SECRET", "")
        self._client = httpx.AsyncClient(timeout=2.0)

    async def send(self, event: dict[str, Any]) -> bool:
        try:
            r = await self._client.post(
                self._url, json=event, headers={"X-Warden-Model-Gateway-Key": self._secret}
            )
        except httpx.HTTPError as exc:
            log.warning("MODEL_CALL not recorded: %s", type(exc).__name__)
            return False
        if r.status_code != 201:
            log.warning("MODEL_CALL not recorded: warden-core answered %s", r.status_code)
            return False
        return True

    async def async_log_success_event(
        self, kwargs: dict[str, Any], response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        await self.send(model_call_event(kwargs, response_obj, start_time, end_time))

    async def async_log_failure_event(
        self, kwargs: dict[str, Any], response_obj: Any, start_time: Any, end_time: Any
    ) -> None:
        exc = kwargs.get("exception")
        name = type(exc).__name__ if exc is not None else "error"
        await self.send(model_call_event(kwargs, None, start_time, end_time, error=name))


proxy_handler_instance = WardenAuditLogger()
