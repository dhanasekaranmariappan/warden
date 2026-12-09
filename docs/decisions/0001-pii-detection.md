# ADR 0001: Pattern-based PII detection in the MVP, Presidio later

- Status: accepted
- Date: 2026-12-09
- Milestone: M3

## Context
CLAUDE.md lists Microsoft Presidio for PII detection. Presidio needs a spaCy language
model, which adds about 500 MB of memory to warden-core, a large download, and minutes to
every CI run. The laptop budget (ARCHITECTURE section 9) is tight, and M3 needs fast,
deterministic tests.

## Decision
M3 ships `DefaultGuardrails` with pattern recognisers (e-mail, phone, IBAN, Luhn-checked
payment cards, Finnish personal identity codes, Indian PAN and Aadhaar) plus a list of
known customer names loaded from the sample customer data. It sits behind the same
`Guardrails` interface, runs within a 500 ms budget, and fails closed.

## Consequences
- Free-text names that are not in a known list are not detected. Personal data in
  free text from unknown people can therefore pass as `internal`.
- Guardrails only *inform* policy, and external sends of `personal` data still need
  approval, so a miss lowers the classification; it does not bypass the gateway.
- Adding Presidio later is an adapter behind `Guardrails.check()`, enabled by config,
  with the same tests plus a free-text name corpus. Planned for after M5.
