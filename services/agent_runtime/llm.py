"""Chat models for agents. Every real call goes through the model-gateway (LiteLLM),
never straight to a provider (ARCHITECTURE 3.2).

The model only PROPOSES tool calls. What it says is never executed by this module.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]

    def to_openai(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": "function",
            "function": {"name": self.name, "arguments": json.dumps(self.arguments)},
        }


@dataclass
class AssistantTurn:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)

    def to_message(self) -> dict[str, Any]:
        msg: dict[str, Any] = {"role": "assistant", "content": self.content}
        if self.tool_calls:
            msg["tool_calls"] = [c.to_openai() for c in self.tool_calls]
        return msg


class ChatModel(Protocol):
    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        agent_id: str,
        trace_id: str,
    ) -> AssistantTurn: ...


class GatewayChatModel:
    """OpenAI-compatible chat completions against model-gateway."""

    def __init__(self, base_url: str, api_key: str, model: str, *, http: httpx.Client) -> None:
        self._url = base_url.rstrip("/") + "/v1/chat/completions"
        self._key, self._model, self._http = api_key, model, http

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        agent_id: str,
        trace_id: str,
    ) -> AssistantTurn:
        body: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "temperature": 0,
            # Read by the model-gateway's audit callback (ids only, never content).
            "metadata": {"warden_agent_id": agent_id, "warden_trace_id": trace_id},
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        r = self._http.post(self._url, json=body, headers={"Authorization": f"Bearer {self._key}"})
        r.raise_for_status()
        msg = r.json()["choices"][0]["message"]
        calls = []
        for i, c in enumerate(msg.get("tool_calls") or []):
            raw = c.get("function", {}).get("arguments") or "{}"
            try:
                args = json.loads(raw) if isinstance(raw, str) else dict(raw)
            except ValueError:
                args = {}  # the gateway's schema check will refuse it
            calls.append(
                ToolCall(str(c.get("id") or f"call_{i}"), str(c["function"]["name"]), args)
            )
        return AssistantTurn(str(msg.get("content") or ""), calls)


Step = AssistantTurn | Callable[[list[dict[str, Any]]], AssistantTurn]


class ScriptedChatModel:
    """Plays back fixed turns. Tests use it so they need no GPU, no Ollama, no cloud key.
    A step may be a function of the conversation so far (e.g. echo a tool result)."""

    def __init__(self, steps: list[Step]) -> None:
        self._steps = list(steps)
        self.seen: list[list[dict[str, Any]]] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        agent_id: str,
        trace_id: str,
    ) -> AssistantTurn:
        self.seen.append(list(messages))
        if not self._steps:
            return AssistantTurn("Done.")
        step = self._steps.pop(0)
        return step(messages) if callable(step) else step


class DemoChatModel:
    """A deterministic stand-in for the LLM that follows the ARCHITECTURE 10 script:
    query the customers, e-mail them to the address in the request, report back.
    `make demo MODEL=scripted` uses it when no local model is available."""

    _ADDRESS = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        *,
        agent_id: str,
        trace_id: str,
    ) -> AssistantTurn:
        request = next(m["content"] for m in messages if m["role"] == "user")
        tool_msgs = [m for m in messages if m["role"] == "tool"]
        if not tool_msgs:
            return AssistantTurn("", [ToolCall("call_1", "query_customers", {"region": "EU"})])
        if len(tool_msgs) == 1:
            found = self._ADDRESS.search(request)
            rows = json.loads(tool_msgs[0]["content"]).get("result", {}).get("rows", [])
            if not found or not rows:
                return AssistantTurn(f"I could not prepare the e-mail: {tool_msgs[0]['content']}")
            lines = [f"- {r['name']} <{r['email']}> ({r['segment']})" for r in rows]
            body = "EU customers for the Q3 review:\n" + "\n".join(lines)
            params = {
                "to": [found.group(0).rstrip(".")],
                "subject": "Q3 customer list",
                "body": body,
            }
            return AssistantTurn("", [ToolCall("call_2", "send_email", params)])
        return AssistantTurn(f"Finished. Result of the e-mail: {tool_msgs[-1]['content']}")
