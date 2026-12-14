"""Runs agent tasks: one LangGraph thread per task, paused while a human decides.

The runner polls GET /v1/actions/{id} (with the agent's own token) for held actions and
resumes the graph with the outcome. Nothing here can execute a tool: the graph's only
way to act is WardenToolClient.propose().
"""

from __future__ import annotations

import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from langchain_core.runnables import RunnableConfig
from langgraph.types import Command
from opentelemetry import trace

from agent_runtime.agents import AGENTS, AgentSpec
from agent_runtime.client import Outcome, WardenToolClient
from agent_runtime.graph import build_graph
from agent_runtime.llm import ChatModel

tracer = trace.get_tracer("warden.agent_runtime")

# (agent spec, user token, chain token or None) -> a client acting as that agent
ClientFactory = Callable[[AgentSpec, str, str | None], WardenToolClient]
LlmFactory = Callable[[str, str], ChatModel]  # (model name, agent id) -> chat model


@dataclass
class Task:
    id: str
    agent_id: str
    status: str = "running"  # running | waiting_approval | done | failed
    answer: str = ""
    error: str = ""
    trace_id: str = ""
    events: list[dict[str, Any]] = field(default_factory=list)
    waiting_for: list[str] = field(default_factory=list)  # approval ids

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "agent_id": self.agent_id,
            "status": self.status,
            "answer": self.answer,
            "error": self.error,
            "trace_id": self.trace_id,
            "events": self.events,
            "waiting_for": self.waiting_for,
        }


class TaskRunner:
    def __init__(
        self,
        *,
        clients: ClientFactory,
        llms: LlmFactory,
        agents: dict[str, AgentSpec] | None = None,
        poll_seconds: float = 2.0,
        approval_wait_seconds: float = 1800.0,
    ) -> None:
        self._clients = clients
        self._llms = llms
        self._agents = agents or AGENTS
        self._poll = poll_seconds
        self._max_wait = approval_wait_seconds
        self._tasks: dict[str, Task] = {}
        self._lock = threading.Lock()

    # -- public ------------------------------------------------------------------------

    def start(
        self, agent_id: str, prompt: str, user_token: str, *, username: str, model: str
    ) -> Task:
        task = self._new(agent_id)
        threading.Thread(
            target=self._run_safely,
            args=(task, prompt, user_token, username, model, None),
            daemon=True,
        ).start()
        return task

    def run(
        self,
        agent_id: str,
        prompt: str,
        user_token: str,
        *,
        username: str,
        model: str,
        chain: str | None = None,
    ) -> Task:
        """Synchronous: returns when the task is done (or failed)."""
        task = self._new(agent_id)
        self._run_safely(task, prompt, user_token, username, model, chain)
        return task

    def get(self, task_id: str) -> Task | None:
        with self._lock:
            return self._tasks.get(task_id)

    # -- internals ---------------------------------------------------------------------

    def _new(self, agent_id: str) -> Task:
        if agent_id not in self._agents:
            raise KeyError(f"unknown agent {agent_id!r}")
        task = Task(id=str(uuid.uuid4()), agent_id=agent_id)
        with self._lock:
            self._tasks[task.id] = task
        return task

    def _run_safely(self, task: Task, *args: Any) -> None:
        try:
            self._run(task, *args)
        except Exception as exc:  # noqa: BLE001  (reported on the task, never executed)
            task.status, task.error = "failed", f"{type(exc).__name__}: {exc}"[:300]

    def _run(
        self,
        task: Task,
        prompt: str,
        user_token: str,
        username: str,
        model: str,
        chain: str | None,
    ) -> None:
        spec = self._agents[task.agent_id]
        client = self._clients(spec, user_token, chain)
        with tracer.start_as_current_span("agent.task") as span:
            span.set_attribute("warden.agent_id", spec.id)
            task.trace_id = format(span.get_span_context().trace_id, "032x")

            def run_tool(name: str, args: dict[str, Any]) -> Outcome:
                if name in spec.delegates_to:
                    return self._delegate(spec, client, name, args, user_token, username, model)
                return client.propose(name, args)

            graph = build_graph(
                agent_id=spec.id,
                llm=self._llms(model, spec.id),
                tools=spec.tools,
                run_tool=run_tool,
                trace_id=lambda: task.trace_id,
            )
            config: RunnableConfig = {"configurable": {"thread_id": task.id}}
            state: dict[str, Any] = {
                "messages": [
                    {"role": "system", "content": spec.system_prompt(username)},
                    {"role": "user", "content": prompt},
                ],
                "events": [],
                "pending": [],
                "turns": 0,
            }
            result = graph.invoke(state, config)
            while result.get("__interrupt__"):
                task.events = list(result.get("events", []))
                pending = result["__interrupt__"][0].value["pending"]
                task.status = "waiting_approval"
                task.waiting_for = [p["approval_id"] for p in pending]
                decisions = self._wait_for_decisions(client, pending)
                task.status, task.waiting_for = "running", []
                resume: Command[Any] = Command(resume=decisions)
                result = graph.invoke(resume, config)
            task.events = list(result.get("events", []))
            task.answer = str(result["messages"][-1].get("content") or "")
            task.status = "done"

    def _wait_for_decisions(
        self, client: WardenToolClient, pending: list[dict[str, Any]]
    ) -> dict[str, dict[str, Any]]:
        deadline = time.monotonic() + self._max_wait
        decisions: dict[str, dict[str, Any]] = {}
        while len(decisions) < len(pending):
            for p in pending:
                if p["action_id"] in decisions:
                    continue
                outcome = client.status(p["action_id"])
                if outcome.status != "pending":
                    decisions[p["action_id"]] = outcome.to_dict()
            if len(decisions) < len(pending):
                if time.monotonic() > deadline:
                    for p in pending:
                        decisions.setdefault(
                            p["action_id"],
                            {"status": "denied", "reasons": ["no decision in time"]},
                        )
                    break
                time.sleep(self._poll)
        return decisions

    def _delegate(
        self,
        spec: AgentSpec,
        client: WardenToolClient,
        tool: str,
        args: dict[str, Any],
        user_token: str,
        username: str,
        model: str,
    ) -> Outcome:
        """Agent-to-agent: get a signed chain from warden-core, run the other agent with it."""
        target = spec.delegates_to[tool]
        try:
            chain = client.delegate(target)
        except PermissionError as exc:
            return Outcome("denied", reasons=[str(exc)])
        sub = self.run(
            target,
            str(args.get("request", "")),
            user_token,
            username=username,
            model=model,
            chain=chain,
        )
        if sub.status != "done":
            return Outcome("failed", reasons=[sub.error or sub.status])
        return Outcome(
            "executed",
            result={"agent": target, "answer": sub.answer, "actions": sub.events},
        )
