"""Send every scenario fixture to a running OPA and check the decision.

Run with:  OPA_URL=http://localhost:8181 pytest -m integration
"""

import json
import os
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.integration

OPA_URL = os.environ.get("OPA_URL", "http://localhost:8181")
SCENARIOS = sorted(Path(__file__).parents[2].joinpath("policies", "scenarios").glob("*.json"))


@pytest.mark.parametrize("path", SCENARIOS, ids=lambda p: p.stem)
def test_opa_decision_matches_expected_effect(path: Path) -> None:
    data = json.loads(path.read_text())
    resp = httpx.post(
        f"{OPA_URL}/v1/data/warden/authz/decision",
        json={"input": data["input"]},
        timeout=5,
    )
    resp.raise_for_status()
    decision = resp.json()["result"]
    assert decision["effect"] == data["expected_effect"], decision["reasons"]
    assert isinstance(decision["reasons"], list) and decision["reasons"]
