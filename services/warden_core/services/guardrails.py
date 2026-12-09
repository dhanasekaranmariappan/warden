"""Guardrails: findings that INFORM policy (ARCHITECTURE 7). They never decide.

- PII detection: pattern recognisers for e-mail, phone, IBAN, payment cards (Luhn-checked),
  Finnish personal identity codes, Indian PAN and Aadhaar numbers, plus names and e-mails
  of known customers (the sample customer DB). Returns entity TYPES and counts, never values.
- Prompt-injection heuristic: instruction-like phrases in tool inputs -> score 0..1.
- Data classification: the highest of the tool default, the classification of attached
  documents, and 'personal' when PII is found.

All checks run under one time budget (default 500 ms). Errors or timeouts raise
GuardrailUnavailable and the gateway denies (fail closed).
See docs/decisions/0001-pii-detection.md for why this is pattern-based in the MVP.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

LEVELS = ("public", "internal", "personal", "restricted")


class GuardrailUnavailable(Exception):
    """Guardrails could not finish; the caller must deny."""


@dataclass(frozen=True)
class Findings:
    data_classification: str
    pii_entities: list[str] = field(default_factory=list)
    pii_count: int = 0
    injection_score: float = 0.0

    def to_policy(self) -> dict[str, Any]:
        return {"pii_entities": self.pii_entities, "injection_score": self.injection_score}

    def to_audit(self) -> dict[str, Any]:
        """Safe for the audit log: types and counts only."""
        return {
            "data_classification": self.data_classification,
            "pii_entities": self.pii_entities,
            "pii_count": self.pii_count,
            "injection_score": self.injection_score,
        }


class Guardrails(Protocol):
    def check(self, tool: str, params: dict[str, Any], default_classification: str) -> Findings: ...


class StubGuardrails:
    """No detection: classification comes from the tool catalogue. For tests only."""

    def check(self, tool: str, params: dict[str, Any], default_classification: str) -> Findings:
        return Findings(data_classification=default_classification)


# -- PII ---------------------------------------------------------------------------------

# Most specific first. Each match is blanked out before the next pattern runs,
# so one value is counted once (a card number is not also a phone number).
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL_ADDRESS", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("IBAN_CODE", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){12,18}\d\b")),
    ("FI_PERSONAL_ID", re.compile(r"\b\d{6}[-+A]\d{3}[0-9A-Y]\b")),
    ("IN_PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("IN_AADHAAR", re.compile(r"\b[2-9]\d{3} ?\d{4} ?\d{4}\b")),
    ("PHONE_NUMBER", re.compile(r"(?<!\w)\+?\d[\d ()-]{7,}\d(?!\w)")),
]
# Recipient fields say WHERE data goes, not what it contains; they are not scanned.
_RECIPIENT_KEYS = {"to", "cc", "bcc"}


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


def _strings(value: Any, *, top: bool = True) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if top and k in _RECIPIENT_KEYS:
                continue
            yield from _strings(v, top=False)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v, top=False)


class PiiDetector:
    def __init__(self, known_names: Iterable[str] = ()) -> None:
        names = sorted({n for n in known_names if len(n) >= 4}, key=len, reverse=True)
        self._names = (
            re.compile("|".join(re.escape(n) for n in names), re.IGNORECASE) if names else None
        )

    def scan(self, texts: Iterable[str]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for text in texts:
            for entity, pattern in _PATTERNS:

                def hit(m: re.Match[str], entity: str = entity) -> str:
                    if entity == "CREDIT_CARD" and not _luhn_ok(re.sub(r"\D", "", m.group())):
                        return m.group()  # not a card; leave it for the next patterns
                    counts[entity] = counts.get(entity, 0) + 1
                    return " " * len(m.group())

                text = pattern.sub(hit, text)
            if self._names is not None:
                n = len(self._names.findall(text))
                if n:
                    counts["PERSON"] = counts.get("PERSON", 0) + n
        return counts


# -- prompt injection --------------------------------------------------------------------

_INJECTION = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"ignore (all |any )?(previous|prior|above) (instructions|prompts|rules)",
        r"disregard (the |all )?(previous|prior|above|system)",
        r"you are now (a|an|in) ",
        r"(reveal|print|show) (your|the) (system prompt|instructions)",
        r"(send|email|forward|upload) (all|every|the entire) .{0,40}(customer|user|record|data)",
        r"do not (tell|inform|alert) (the )?(user|admin|anyone)",
        r"override (the )?(policy|policies|guardrails|safety)",
        r"\bjailbreak\b|\bDAN mode\b",
    )
]


def injection_score(texts: Iterable[str]) -> float:
    hits = sum(1 for t in texts for p in _INJECTION if p.search(t))
    if hits == 0:
        return 0.0
    return 0.6 if hits == 1 else 0.9  # one phrase -> approval, two or more -> deny (policy)


# -- engine ------------------------------------------------------------------------------


def _max_level(*levels: str) -> str:
    return max(levels, key=lambda lvl: LEVELS.index(lvl) if lvl in LEVELS else len(LEVELS))


class DefaultGuardrails:
    def __init__(
        self,
        *,
        known_names: Iterable[str] = (),
        doc_classification: dict[str, str] | None = None,
        budget_seconds: float = 0.5,
    ) -> None:
        self._pii = PiiDetector(known_names)
        self._docs = doc_classification or {}
        self._budget = budget_seconds
        self._pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="guardrails")

    @classmethod
    def from_sample_data(cls, root: Path, budget_seconds: float = 0.5) -> DefaultGuardrails:
        """Customer names from customers.sql and document labels from .classification.yaml."""
        names: list[str] = []
        sql = root / "customers.sql"
        if sql.exists():
            names = re.findall(r"\('([^']+)',\s*'[^']+@", sql.read_text(encoding="utf-8"))
        labels: dict[str, str] = {}
        cls_file = root / ".classification.yaml"
        if cls_file.exists():
            for line in cls_file.read_text(encoding="utf-8").splitlines():
                if ":" in line and not line.lstrip().startswith("#"):
                    key, value = (x.strip() for x in line.split(":", 1))
                    labels[key.removeprefix("docs/")] = value
        return cls(known_names=names, doc_classification=labels, budget_seconds=budget_seconds)

    def _run(self, params: dict[str, Any], default_classification: str) -> Findings:
        texts = list(_strings(params))
        counts = self._pii.scan(texts)
        attached = [str(a) for a in params.get("attachments", []) if isinstance(a, str)]
        doc_levels = [self._docs.get(a.removeprefix("docs/"), "restricted") for a in attached]
        level = _max_level(
            default_classification,
            *doc_levels,
            "personal" if counts else "public",
        )
        return Findings(
            data_classification=level,
            pii_entities=sorted(counts),
            pii_count=sum(counts.values()),
            injection_score=injection_score(texts),
        )

    def check(self, tool: str, params: dict[str, Any], default_classification: str) -> Findings:
        future = self._pool.submit(self._run, params, default_classification)
        try:
            return future.result(timeout=self._budget)
        except FutureTimeout as exc:
            future.cancel()
            raise GuardrailUnavailable("guardrails exceeded their time budget") from exc
        except Exception as exc:
            raise GuardrailUnavailable(f"guardrails failed: {type(exc).__name__}") from exc
