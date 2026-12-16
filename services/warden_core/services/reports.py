"""Compliance report (ARCHITECTURE 12): evidence from the audit log for a period.

Everything comes from the signed audit log and the registry; the chain is verified
while the report is built, so the report says whether its own evidence is intact.
Output: Markdown, HTML (for the browser) or PDF (WeasyPrint).

This report supports compliance work. It is not legal advice.
"""

from __future__ import annotations

import html
import statistics
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import markdown
import psycopg
from jinja2 import Environment, FileSystemLoader, StrictUndefined
from psycopg.rows import dict_row

from warden_core.audit.verifier import VerifyResult

TEMPLATES = Path(__file__).resolve().parents[1] / "report_templates"

LIFECYCLE = ("AGENT_REGISTERED", "AGENT_UPDATED", "AGENT_SUSPENDED", "AGENT_REACTIVATED")


@dataclass
class ComplianceReport:
    start: datetime
    end: datetime
    generated_at: datetime
    chain: VerifyResult | None  # None = the signer was unavailable
    chain_error: str = ""
    tool_runner_runtime: str = "runc"
    events_in_period: int = 0
    events_total: int = 0
    agents: list[dict[str, Any]] = field(default_factory=list)
    decisions: dict[str, int] = field(default_factory=dict)
    decisions_by_source: dict[str, int] = field(default_factory=dict)
    top_deny_reasons: list[tuple[str, int]] = field(default_factory=list)
    approvals: dict[str, int] = field(default_factory=dict)
    approval_minutes_median: float | None = None
    lifecycle: list[dict[str, Any]] = field(default_factory=list)
    suspensions: list[dict[str, Any]] = field(default_factory=list)
    policy_versions: list[dict[str, Any]] = field(default_factory=list)
    guardrails: dict[str, int] = field(default_factory=dict)
    model_calls: dict[str, int] = field(default_factory=dict)
    delegations: int = 0

    @property
    def chain_status(self) -> str:
        if self.chain is None:
            return "UNAVAILABLE"
        return "OK" if self.chain.ok else "BROKEN"


def parse_period(
    start: str | None, end: str | None, now: datetime | None = None
) -> tuple[datetime, datetime]:
    """Dates (YYYY-MM-DD) or ISO timestamps. 'to' as a date includes that whole day.
    Default: the last 30 days."""
    now = now or datetime.now(UTC)

    def parse(value: str, *, is_end: bool) -> datetime:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        if is_end and len(value) == 10:  # a bare date: up to the end of that day
            dt += timedelta(days=1)
        return dt

    end_dt = parse(end, is_end=True) if end else now
    start_dt = parse(start, is_end=False) if start else end_dt - timedelta(days=30)
    if start_dt >= end_dt:
        raise ValueError("'from' must be before 'to'")
    if end_dt - start_dt > timedelta(days=366):
        raise ValueError("the period can be at most one year")
    return start_dt, end_dt


def build_report(
    dsn: str,
    start: datetime,
    end: datetime,
    *,
    verify: Any,
    tool_runner_runtime: str = "runc",
) -> ComplianceReport:
    """`verify` is a zero-argument callable returning a VerifyResult (the whole chain)."""
    try:
        chain: VerifyResult | None = verify()
        chain_error = ""
    except Exception as exc:  # noqa: BLE001  (shown in the report as UNAVAILABLE)
        chain, chain_error = None, type(exc).__name__
    r = ComplianceReport(
        start=start,
        end=end,
        generated_at=datetime.now(UTC),
        chain=chain,
        chain_error=chain_error,
        tool_runner_runtime=tool_runner_runtime,
    )
    period = (start, end)
    with psycopg.connect(dsn, row_factory=dict_row) as conn:

        def rows(sql: str, extra: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
            return conn.execute(sql, (*period, *extra)).fetchall()

        total = conn.execute("SELECT count(*) AS n FROM audit_log").fetchone()
        r.events_total = int(total["n"]) if total else 0
        r.events_in_period = int(
            rows("SELECT count(*) AS n FROM audit_log WHERE ts >= %s AND ts < %s")[0]["n"]
        )

        # Agents: current state + what each did in the period
        activity = {
            x["agent_id"]: x
            for x in rows(
                """SELECT agent_id,
                          count(*) FILTER (WHERE event_type = 'ACTION_EXECUTED') AS executed,
                          count(*) FILTER (WHERE event_type = 'POLICY_DECISION'
                                           AND payload->>'effect' = 'deny') AS denied,
                          count(*) FILTER (WHERE event_type = 'APPROVAL_REQUESTED') AS held
                   FROM audit_log WHERE ts >= %s AND ts < %s AND agent_id IS NOT NULL
                   GROUP BY agent_id"""
            )
        }
        for a in conn.execute(
            "SELECT id, display_name, owner_sub, risk_level, status, allowed_tools, "
            "created_at FROM agents ORDER BY id"
        ).fetchall():
            act = activity.get(a["id"], {})
            r.agents.append(
                {
                    **a,
                    "executed": act.get("executed", 0),
                    "denied": act.get("denied", 0),
                    "held": act.get("held", 0),
                }
            )

        for x in rows(
            # Decisions audited before M5 carry no "source"; count them rather than crash.
            """SELECT payload->>'effect' AS effect,
                      COALESCE(payload->>'source', 'not recorded (before M5)') AS source,
                      count(*) AS n
               FROM audit_log WHERE event_type = 'POLICY_DECISION' AND ts >= %s AND ts < %s
               GROUP BY 1, 2"""
        ):
            r.decisions[x["effect"]] = r.decisions.get(x["effect"], 0) + x["n"]
            r.decisions_by_source[x["source"]] = r.decisions_by_source.get(x["source"], 0) + x["n"]
        r.top_deny_reasons = [
            (x["reason"], x["n"])
            for x in rows(
                """SELECT reason, count(*) AS n FROM audit_log,
                          jsonb_array_elements_text(payload->'reasons') AS reason
                   WHERE event_type = 'POLICY_DECISION' AND payload->>'effect' = 'deny'
                     AND ts >= %s AND ts < %s
                   GROUP BY reason ORDER BY n DESC, reason LIMIT 8"""
            )
        ]

        for x in rows(
            """SELECT event_type, count(*) AS n FROM audit_log
               WHERE event_type LIKE 'APPROVAL\\_%%' AND ts >= %s AND ts < %s GROUP BY 1"""
        ):
            r.approvals[x["event_type"].removeprefix("APPROVAL_").lower()] = x["n"]
        waits = [
            float(x["minutes"])
            for x in rows(
                """SELECT extract(epoch FROM d.ts - q.ts) / 60 AS minutes
                   FROM audit_log d JOIN audit_log q
                     ON q.event_type = 'APPROVAL_REQUESTED'
                    AND q.payload->>'approval_id' = d.payload->>'approval_id'
                   WHERE d.event_type IN ('APPROVAL_GRANTED', 'APPROVAL_REJECTED')
                     AND d.ts >= %s AND d.ts < %s"""
            )
        ]
        r.approval_minutes_median = round(statistics.median(waits), 1) if waits else None

        r.lifecycle = conn.execute(
            """SELECT ts, event_type, agent_id, actor_sub,
                      payload->>'from' AS from_status, payload->>'to' AS to_status,
                      payload->>'reason' AS reason
               FROM audit_log WHERE event_type = ANY(%s) AND ts >= %s AND ts < %s
               ORDER BY seq""",
            (list(LIFECYCLE), *period),
        ).fetchall()

        r.suspensions = rows(
            """SELECT ts, agent_id, actor_sub, payload->'blocked_after_ms' AS blocked_after_ms,
                      payload->'steps' AS steps
               FROM audit_log WHERE event_type = 'AGENT_CREDENTIALS_REVOKED'
                 AND ts >= %s AND ts < %s ORDER BY seq"""
        )

        r.policy_versions = rows(
            """SELECT payload->>'policy_version' AS version, min(ts) AS first_seen,
                      max(ts) AS last_seen, count(*) AS decisions
               FROM audit_log WHERE event_type = 'POLICY_DECISION' AND payload ? 'policy_version'
                 AND ts >= %s AND ts < %s
               GROUP BY 1 ORDER BY 2"""
        )

        g = rows(
            """SELECT count(*) AS checked,
                      count(*) FILTER (WHERE jsonb_array_length(payload->'pii_entities') > 0)
                        AS pii,
                      count(*) FILTER (WHERE (payload->>'injection_score')::float >= 0.6)
                        AS injection,
                      count(*) FILTER (WHERE payload->>'data_classification' = 'restricted')
                        AS restricted
               FROM audit_log WHERE event_type = 'GUARDRAIL_FINDINGS' AND ts >= %s AND ts < %s"""
        )[0]
        r.guardrails = {k: int(v) for k, v in g.items()}

        m = rows(
            """SELECT count(*) AS calls,
                      count(*) FILTER (WHERE payload->>'status' = 'failure') AS failures,
                      coalesce(sum((payload->>'prompt_tokens')::int), 0) AS prompt_tokens,
                      coalesce(sum((payload->>'completion_tokens')::int), 0) AS completion_tokens
               FROM audit_log WHERE event_type = 'MODEL_CALL' AND ts >= %s AND ts < %s"""
        )[0]
        r.model_calls = {k: int(v) for k, v in m.items()}
        r.delegations = int(
            rows(
                "SELECT count(*) AS n FROM audit_log WHERE event_type = 'DELEGATION_GRANTED' "
                "AND ts >= %s AND ts < %s"
            )[0]["n"]
        )
    return r


def generate(
    dsn: str, signer: Any, start: datetime, end: datetime, *, tool_runner_runtime: str
) -> ComplianceReport:
    from warden_core.audit import verify_chain

    return build_report(
        dsn,
        start,
        end,
        verify=lambda: verify_chain(dsn, signer, Path("exports/checkpoints.jsonl")),
        tool_runner_runtime=tool_runner_runtime,
    )


def render(report: ComplianceReport, fmt: str) -> tuple[bytes, str, str]:
    """-> (content, media type, file extension)"""
    if fmt == "pdf":
        return render_pdf(report), "application/pdf", "pdf"
    if fmt == "html":
        return render_html(report).encode(), "text/html; charset=utf-8", "html"
    return render_markdown(report).encode(), "text/markdown; charset=utf-8", "md"


# -- rendering -----------------------------------------------------------------------------


def _cell(value: Any) -> str:
    """Safe inside a Markdown table and in the HTML made from it: no raw HTML, no pipes,
    no line breaks."""
    text = html.escape(str(value), quote=False)
    return text.replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _ts(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def render_markdown(report: ComplianceReport) -> str:
    env = Environment(
        loader=FileSystemLoader(TEMPLATES),
        undefined=StrictUndefined,
        autoescape=False,  # noqa: S701  (Markdown; every value goes through |cell)
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters["cell"] = _cell
    env.filters["ts"] = _ts
    return env.get_template("compliance.md.j2").render(r=report)


CSS = """
@page { size: A4; margin: 18mm 16mm; @bottom-right { content: counter(page) " / " counter(pages);
        font-size: 8pt; color: #666; } }
body { font-family: "DejaVu Sans", Arial, sans-serif; font-size: 9.5pt; line-height: 1.4;
       color: #1a1a1a; }
h1 { font-size: 17pt; margin-bottom: 2pt; } h2 { font-size: 12.5pt; margin-top: 16pt;
     border-bottom: 1px solid #ccc; padding-bottom: 2pt; } h3 { font-size: 10.5pt; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0; font-size: 8.5pt; }
th, td { border: 1px solid #d0d0d0; padding: 3pt 5pt; text-align: left; vertical-align: top; }
th { background: #f2f2f2; } code { font-size: 8.5pt; }
blockquote { margin: 6pt 0; padding: 4pt 8pt; border-left: 3px solid #999; color: #444; }
"""


def render_html(report: ComplianceReport) -> str:
    body = markdown.markdown(render_markdown(report), extensions=["tables"])
    title = f"Warden compliance report {report.start:%Y-%m-%d} to {report.end:%Y-%m-%d}"
    return (
        f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{html.escape(title)}</title>"
        f"<style>{CSS}</style></head><body>{body}</body></html>"
    )


def render_pdf(report: ComplianceReport) -> bytes:
    from weasyprint import HTML  # imported on demand: it is heavy

    pdf: bytes = HTML(string=render_html(report)).write_pdf()
    return pdf
