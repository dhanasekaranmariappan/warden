"""Prometheus metrics (GET /metrics).

Counters are derived from audit events as they are written, so the numbers on a dashboard
and the evidence in the audit log come from the same source. Gauges (agents by status,
pending approvals) are read from the database at scrape time.

Labels are bounded and carry no personal data: event types, decision effects and
sources, tool names from the catalogue, approval outcomes.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from typing import Any

import psycopg
from prometheus_client import CollectorRegistry, Counter, Histogram, generate_latest
from prometheus_client.core import GaugeMetricFamily
from prometheus_client.registry import Collector

log = logging.getLogger("warden.metrics")

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


class _DatabaseGauges(Collector):
    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    def collect(self) -> Iterator[GaugeMetricFamily]:
        agents = GaugeMetricFamily(
            "warden_agents", "Registered agents by status", labels=["status"]
        )
        pending = GaugeMetricFamily("warden_pending_approvals", "Actions waiting for a human")
        try:
            with psycopg.connect(self._dsn, connect_timeout=2) as conn:
                for status, n in conn.execute(
                    "SELECT status, count(*) FROM agents GROUP BY status"
                ).fetchall():
                    agents.add_metric([status], n)
                row = conn.execute(
                    "SELECT count(*) FROM pending_actions WHERE status = 'pending'"
                ).fetchone()
                pending.add_metric([], row[0] if row else 0)
        except psycopg.Error as exc:  # a scrape must never take warden-core down
            log.warning("metrics: database gauges unavailable: %s", type(exc).__name__)
            return
        yield agents
        yield pending


class Metrics:
    def __init__(self, dsn: str | None = None) -> None:
        self.registry = CollectorRegistry()
        r = self.registry
        self.audit_events = Counter(
            "warden_audit_events", "Audit events written", ["event_type"], registry=r
        )
        self.decisions = Counter(
            "warden_policy_decisions", "Gateway decisions", ["effect", "source"], registry=r
        )
        self.actions = Counter(
            "warden_actions", "Tool executions by outcome", ["tool", "outcome"], registry=r
        )
        self.approvals = Counter(
            "warden_approvals", "Approval requests and decisions", ["outcome"], registry=r
        )
        self.suspensions = Counter("warden_suspensions", "Kill-switch activations", registry=r)
        self.model_calls = Counter(
            "warden_model_calls", "LLM calls through model-gateway", ["status"], registry=r
        )
        self.model_tokens = Counter(
            "warden_model_tokens", "LLM tokens through model-gateway", ["kind"], registry=r
        )
        self.guardrail_findings = Counter(
            "warden_guardrail_findings", "Proposals with guardrail findings", ["kind"], registry=r
        )
        self.propose_seconds = Histogram(
            "warden_propose_seconds",
            "Time to answer a proposal (decision, plus execution when allowed)",
            ["status_code"],
            buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10),
            registry=r,
        )
        self.suspend_to_block = Histogram(
            "warden_suspend_to_block_seconds",
            "From kill switch to the agent being blocked",
            buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5),
            registry=r,
        )
        if dsn:
            r.register(_DatabaseGauges(dsn))

    def on_audit(self, event_type: str, payload: dict[str, Any]) -> None:
        """Called by AuditWriter after each committed append. Never raises."""
        try:
            self._observe(event_type, payload)
        except Exception:  # noqa: BLE001
            log.exception("metrics: could not observe %s", event_type)

    def _observe(self, event_type: str, payload: dict[str, Any]) -> None:
        self.audit_events.labels(event_type).inc()
        if event_type == "POLICY_DECISION":
            self.decisions.labels(payload.get("effect", "?"), payload.get("source", "?")).inc()
        elif event_type == "ACTION_EXECUTED":
            self.actions.labels(payload.get("tool", "?"), "executed").inc()
        elif event_type == "ACTION_FAILED":
            self.actions.labels(payload.get("tool", "?"), "failed").inc()
        elif event_type.startswith("APPROVAL_"):
            self.approvals.labels(event_type.removeprefix("APPROVAL_").lower()).inc()
        elif event_type == "AGENT_CREDENTIALS_REVOKED":
            self.suspensions.inc()
            ms = payload.get("blocked_after_ms")
            if isinstance(ms, int | float):
                self.suspend_to_block.observe(ms / 1000)
        elif event_type == "MODEL_CALL":
            self.model_calls.labels(payload.get("status", "?")).inc()
            self.model_tokens.labels("prompt").inc(int(payload.get("prompt_tokens", 0)))
            self.model_tokens.labels("completion").inc(int(payload.get("completion_tokens", 0)))
        elif event_type == "GUARDRAIL_FINDINGS":
            if payload.get("pii_entities"):
                self.guardrail_findings.labels("pii").inc()
            if float(payload.get("injection_score", 0)) >= 0.5:
                self.guardrail_findings.labels("injection").inc()

    def render(self) -> bytes:
        return generate_latest(self.registry)
