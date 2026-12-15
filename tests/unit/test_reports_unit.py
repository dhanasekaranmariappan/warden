"""Report period parsing, safe table cells, metrics never raising."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from warden_core.services.metrics import Metrics
from warden_core.services.reports import _cell, parse_period

NOW = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)


def test_default_period_is_the_last_30_days() -> None:
    start, end = parse_period(None, None, NOW)
    assert end == NOW and (end - start).days == 30


def test_a_bare_end_date_includes_that_whole_day() -> None:
    start, end = parse_period("2026-12-01", "2026-12-14", NOW)
    assert start == datetime(2026, 12, 1, tzinfo=UTC)
    assert end == datetime(2026, 12, 15, tzinfo=UTC)


@pytest.mark.parametrize(
    ("start", "end"),
    [("2026-12-10", "2026-12-01"), ("2024-01-01", "2026-01-01"), ("yesterday", None)],
)
def test_bad_periods(start: str, end: str | None) -> None:
    with pytest.raises(ValueError):
        parse_period(start, end, NOW)


def test_cells_cannot_break_the_table_or_inject_html() -> None:
    assert _cell("<b>x</b> | y\nz") == "&lt;b&gt;x&lt;/b&gt; \\| y z"


def test_metrics_never_raise_on_odd_payloads() -> None:
    m = Metrics()
    m.on_audit("GUARDRAIL_FINDINGS", {"injection_score": "not a number"})
    m.on_audit("AGENT_CREDENTIALS_REVOKED", {"blocked_after_ms": "fast"})
    m.on_audit("MODEL_CALL", {"status": "success", "prompt_tokens": 5})
    text = m.render().decode()
    assert 'warden_model_tokens_total{kind="prompt"} 5.0' in text
    assert "warden_suspensions_total 1.0" in text
