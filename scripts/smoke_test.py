"""M0 acceptance smoke test against the local stack (make up first).

Checks:
  1. Keycloak issues a token for the dev user 'anita' with audience warden-core.
  2. Agent client credentials work for agent-finance-assistant.
  3. OPA answers a decision for every scenario fixture with the expected effect.
  4. OpenBao signs and verifies a payload with the audit-signing Ed25519 key.
Dev passwords come from the environment (see .env.example); never reuse them.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import httpx

KC = os.environ.get("SMOKE_KEYCLOAK_URL", "http://localhost:8080")
OPA = os.environ.get("SMOKE_OPA_URL", "http://localhost:8181")
BAO = os.environ.get("SMOKE_OPENBAO_URL", "http://localhost:8200")
BAO_TOKEN = os.environ.get("OPENBAO_DEV_ROOT_TOKEN", "dev-root-token")
KEY = os.environ.get("WARDEN_AUDIT_SIGNING_KEY", "audit-signing")
DEMO_PW = os.environ.get("DEMO_USER_PASSWORD", "change-me-dev")
AGENT_SECRET = os.environ.get("AGENT_FINANCE_SECRET", "change-me-dev-finance")

TOKEN_URL = f"{KC}/realms/warden/protocol/openid-connect/token"
ok = True


def check(name: str, passed: bool, detail: str = "") -> None:
    global ok
    ok &= passed
    print(f"{'PASS' if passed else 'FAIL'}  {name}{('  - ' + detail) if detail else ''}")


def jwt_claims(token: str) -> dict:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


with httpx.Client(timeout=10) as http:
    # 1. user token
    r = http.post(
        TOKEN_URL,
        data={
            "grant_type": "password",
            "client_id": "warden-dev-cli",
            "username": "anita",
            "password": DEMO_PW,
        },
    )
    if r.status_code == 200:
        claims = jwt_claims(r.json()["access_token"])
        aud = claims.get("aud", [])
        aud = [aud] if isinstance(aud, str) else aud
        roles = claims.get("realm_access", {}).get("roles", [])
        check(
            "Keycloak user token (anita)",
            "warden-core" in aud and "analyst" in roles,
            f"aud={aud} roles={[x for x in roles if x in {'analyst', 'manager'}]}",
        )
    else:
        check("Keycloak user token (anita)", False, f"HTTP {r.status_code}")

    # 2. agent token
    r = http.post(
        TOKEN_URL,
        data={
            "grant_type": "client_credentials",
            "client_id": "agent-finance-assistant",
            "client_secret": AGENT_SECRET,
        },
    )
    check("Keycloak agent token (finance-assistant)", r.status_code == 200, f"HTTP {r.status_code}")

    # 3. OPA scenarios
    scenarios = sorted(Path(__file__).parents[1].joinpath("policies", "scenarios").glob("*.json"))
    wrong = []
    for path in scenarios:
        data = json.loads(path.read_text())
        r = http.post(f"{OPA}/v1/data/warden/authz/decision", json={"input": data["input"]})
        effect = r.json().get("result", {}).get("effect") if r.status_code == 200 else None
        if effect != data["expected_effect"]:
            wrong.append(f"{path.stem}: got {effect}")
    check(f"OPA decisions ({len(scenarios)} scenarios)", not wrong, "; ".join(wrong))

    # 4. OpenBao sign + verify
    headers = {"X-Vault-Token": BAO_TOKEN}
    msg = base64.b64encode(b"warden-smoke-test").decode()
    r = http.post(f"{BAO}/v1/transit/sign/{KEY}", headers=headers, json={"input": msg})
    if r.status_code == 200:
        sig = r.json()["data"]["signature"]
        v = http.post(
            f"{BAO}/v1/transit/verify/{KEY}", headers=headers, json={"input": msg, "signature": sig}
        )
        valid = v.status_code == 200 and v.json()["data"]["valid"]
        check("OpenBao Ed25519 sign + verify", valid)
    else:
        check("OpenBao Ed25519 sign + verify", False, f"HTTP {r.status_code}")

print("\nM0 smoke test:", "ALL PASSED" if ok else "FAILURES ABOVE")
sys.exit(0 if ok else 1)
