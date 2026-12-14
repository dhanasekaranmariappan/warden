"""The agent loop as a LangGraph graph (ARCHITECTURE 3.2).

    model --tool calls--> act --held for approval--> wait (interrupt) --> model
      ^                    |                                               |
      +------results-------+                                               |
      +----------------------------- decisions ---------------------------+

`act` proposes each tool call to the Action Gateway. Anything executed or denied goes
straight back to the model. Anything held (202) makes the graph stop at `wait` with a
LangGraph interrupt; the runtime resumes it with the human's decision once one exists.
`act` and `wait` are separate nodes so that resuming never re-proposes an action.
"""

from __future__ import annotations

import json
import operator
from collections.abc import Callable
from typing import Annotated, Any, TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph
from langgraph.types import interrupt

from agent_runtime.client import Outcome
from agent_runtime.llm import ChatModel

MAX_MODEL_TURNS = 8

ToolExec = Callable[[str, dict[str, Any]], Outcome]


class AgentState(TypedDict):
    messages: Annotated[list[dict[str, Any]], operator.add]
    events: Annotated[list[dict[str, Any]], operator.add]
    pending: list[dict[str, Any]]
    turns: int


def tool_message(call_id: str, outcome: Outcome) -> dict[str, Any]:
    content: dict[str, Any] = {"status": outcome.status}
    if outcome.status == "executed":
        content["result"] = outcome.result
    else:
        content["reasons"] = outcome.reasons
    return {"role": "tool", "tool_call_id": call_id, "content": json.dumps(content)}


def _event(tool: str, outcome: Outcome) -> dict[str, Any]:
    """What the task view shows. No parameter values, no results (they may hold PII)."""
    return {
        "tool": tool,
        "status": outcome.status,
        "action_id": outcome.action_id,
        "approval_id": outcome.approval_id,
        "reasons": outcome.reasons,
    }


def build_graph(
    *,
    agent_id: str,
    llm: ChatModel,
    tools: list[dict[str, Any]],
    run_tool: ToolExec,
    trace_id: Callable[[], str],
) -> CompiledStateGraph[Any, Any, Any, Any]:
    def model(state: AgentState) -> dict[str, Any]:
        turn = llm.complete(state["messages"], tools, agent_id=agent_id, trace_id=trace_id())
        return {"messages": [turn.to_message()], "turns": state["turns"] + 1}

    def after_model(state: AgentState) -> str:
        last = state["messages"][-1]
        if last.get("tool_calls") and state["turns"] < MAX_MODEL_TURNS:
            return "act"
        return END

    def act(state: AgentState) -> dict[str, Any]:
        messages: list[dict[str, Any]] = []
        events: list[dict[str, Any]] = []
        pending: list[dict[str, Any]] = []
        for call in state["messages"][-1]["tool_calls"]:
            name = call["function"]["name"]
            try:
                args = json.loads(call["function"]["arguments"])
            except ValueError:
                args = {}
            outcome = run_tool(name, args if isinstance(args, dict) else {})
            events.append(_event(name, outcome))
            if outcome.status == "pending":
                pending.append({"call_id": call["id"], "tool": name, **outcome.to_dict()})
            else:
                messages.append(tool_message(call["id"], outcome))
        return {"messages": messages, "events": events, "pending": pending}

    def after_act(state: AgentState) -> str:
        return "wait" if state["pending"] else "model"

    def wait(state: AgentState) -> dict[str, Any]:
        # Pauses the graph here. Resumed with {action_id: outcome dict} for every held call.
        decisions: dict[str, dict[str, Any]] = interrupt({"pending": state["pending"]})
        messages, events = [], []
        for p in state["pending"]:
            outcome = Outcome.from_dict(
                decisions.get(p["action_id"])
                or {"status": "denied", "reasons": ["no decision received"]}
            )
            outcome.action_id = p["action_id"]
            outcome.approval_id = p["approval_id"]
            messages.append(tool_message(p["call_id"], outcome))
            events.append(_event(p["tool"], outcome))
        return {"messages": messages, "events": events, "pending": []}

    g: StateGraph[AgentState, Any, Any, Any] = StateGraph(AgentState)
    g.add_node("model", model)
    g.add_node("act", act)
    g.add_node("wait", wait)
    g.add_edge(START, "model")
    g.add_conditional_edges("model", after_model, ["act", END])
    g.add_conditional_edges("act", after_act, ["wait", "model"])
    g.add_edge("wait", "model")
    return g.compile(checkpointer=InMemorySaver())
