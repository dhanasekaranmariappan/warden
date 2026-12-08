"""Sanity checks on the policy scenario fixtures (no services needed)."""

import json
from pathlib import Path

SCENARIOS = sorted(Path(__file__).parents[2].joinpath("policies", "scenarios").glob("*.json"))


def test_there_are_scenarios() -> None:
    assert len(SCENARIOS) >= 16


def test_every_scenario_has_input_and_valid_expected_effect() -> None:
    for path in SCENARIOS:
        data = json.loads(path.read_text())
        assert data["expected_effect"] in {"allow", "deny", "require_approval"}, path.name
        assert {"principal", "action", "context"} <= data["input"].keys(), path.name


def test_all_three_effects_are_covered() -> None:
    effects = {json.loads(p.read_text())["expected_effect"] for p in SCENARIOS}
    assert effects == {"allow", "deny", "require_approval"}
