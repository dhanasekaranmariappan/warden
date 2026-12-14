"""agent-runtime: isolation rules and the pause/resume graph, without any server."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from agent_runtime.client import Outcome
from agent_runtime.graph import build_graph
from agent_runtime.llm import AssistantTurn, ScriptedChatModel, ToolCall
from langgraph.types import Command

RUNTIME = Path(__file__).parents[2] / "services/agent_runtime"
FORBIDDEN = ("warden_core", "tool_runner", "psycopg", "sqlalchemy", "smtplib", "sqlite3")


def test_agent_runtime_imports_no_tools_no_database_no_control_plane() -> None:
    """CLAUDE.md rule 5: agents only act through the Action Gateway."""
    offenders = []
    for path in RUNTIME.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            offenders += [f"{path.name}: {n}" for n in names if n.split(".")[0] in FORBIDDEN]
    assert offenders == []


def _graph(run_tool: Any, steps: list[Any]) -> Any:
    return build_graph(
        agent_id="finance-assistant",
        llm=ScriptedChatModel(steps),
        tools=[],
        run_tool=run_tool,
        trace_id=lambda: "0" * 32,
    )


START = {
    "messages": [{"role": "user", "content": "send it"}],
    "events": [],
    "pending": [],
    "turns": 0,
}


def test_held_action_interrupts_and_resuming_never_proposes_it_again() -> None:
    proposals: list[str] = []

    def run_tool(name: str, args: dict[str, Any]) -> Outcome:
        proposals.append(name)
        return Outcome("pending", "act-1", "appr-1", reasons=["needs a manager"])

    graph = _graph(
        run_tool,
        [
            AssistantTurn("", [ToolCall("c1", "send_email", {"to": ["x@y.org"]})]),
            AssistantTurn("ok"),
        ],
    )
    config = {"configurable": {"thread_id": "t1"}}
    first = graph.invoke(START, config)
    assert first["__interrupt__"][0].value["pending"][0]["approval_id"] == "appr-1"

    resumed = graph.invoke(
        Command(resume={"act-1": {"status": "executed", "result": {"sent": True}}}), config
    )
    assert proposals == ["send_email"]  # once, not again on resume
    assert [e["status"] for e in resumed["events"]] == ["pending", "executed"]
    assert resumed["messages"][-1]["content"] == "ok"


def test_the_model_sees_denials_and_the_loop_is_bounded() -> None:
    def run_tool(name: str, args: dict[str, Any]) -> Outcome:
        return Outcome("denied", "a", reasons=["no"])

    forever = [AssistantTurn("", [ToolCall(f"c{i}", "send_email", {})]) for i in range(20)]
    graph = _graph(run_tool, forever)
    result = graph.invoke(START, {"configurable": {"thread_id": "t2"}})
    assert result["turns"] == 8  # MAX_MODEL_TURNS
    assert '"status": "denied"' in result["messages"][2]["content"]
    assert "args" not in str(result["events"])  # events carry no parameter values


def test_task_api_needs_a_user_token_and_starts_tasks() -> None:
    import httpx
    import jwt
    from agent_runtime.app import RuntimeSettings, create_app
    from agent_runtime.client import StaticCredentials, WardenToolClient
    from agent_runtime.llm import DemoChatModel
    from agent_runtime.runtime import TaskRunner
    from fastapi.testclient import TestClient

    def clients(spec: Any, user_token: str, chain: str | None) -> WardenToolClient:
        http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(503)))
        return WardenToolClient("http://core", StaticCredentials("t"), user_token, http=http)

    runner = TaskRunner(clients=clients, llms=lambda m, a: DemoChatModel())
    api = TestClient(create_app(RuntimeSettings(), runner))
    body = {"agent_id": "finance-assistant", "prompt": "Email EU customers to a@b.org"}
    token = jwt.encode({"preferred_username": "anita"}, "k" * 32, algorithm="HS256")

    def post(extra: dict[str, Any], user: str | None = token) -> int:
        headers = {"X-Warden-User-Token": user} if user else {}
        r = api.post("/v1/tasks", json={**body, **extra}, headers=headers)
        if r.status_code == 202:
            assert api.get(f"/v1/tasks/{r.json()['id']}").status_code == 200
        return r.status_code

    assert post({}, user=None) == 401
    assert post({"agent_id": "nope"}) == 404
    assert post({"model": "gpt-9"}) == 422
    assert post({"model": "scripted"}) == 202
    assert api.get("/v1/tasks/nope").status_code == 404


def test_netcheck_reports_any_broken_rule(monkeypatch: Any, capsys: Any) -> None:
    from agent_runtime import netcheck

    monkeypatch.setattr(netcheck, "reachable", lambda h, p: (h != "postgres" or True, "x"))
    assert netcheck.main() == 1  # everything reachable: postgres etc. must be blocked
    monkeypatch.setattr(
        netcheck, "reachable", lambda h, p: (h in {"warden-core", "model-gateway", "keycloak"}, "x")
    )
    assert netcheck.main() == 0
    assert "network isolation OK" in capsys.readouterr().out
