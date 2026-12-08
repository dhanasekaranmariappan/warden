"""M2 walkthrough against the running stack (make up, then make gateway-demo).

Real Keycloak tokens, the real policy, the real tool-runner and the signed audit log:
  1. finance-assistant, for anita, reads Q3 customers in EU          -> allowed, runs
  2. research-assistant tries the customer database                    -> denied by policy
  3. sara (governance admin) suspends finance-assistant
  4. finance-assistant tries again                                     -> denied before policy
  5. sara reactivates it
Then run `make audit-verify` to check the chain.
"""

from __future__ import annotations

import os
import sys

import httpx

KC = os.environ.get("SMOKE_KEYCLOAK_URL", "http://localhost:8080")
CORE = os.environ.get("SMOKE_CORE_URL", "http://localhost:8000")
PW = os.environ.get("DEMO_USER_PASSWORD", "change-me-dev")
SECRETS = {
    "agent-finance-assistant": os.environ.get("AGENT_FINANCE_SECRET", "change-me-dev-finance"),
    "agent-research-assistant": os.environ.get("AGENT_RESEARCH_SECRET", "change-me-dev-research"),
}
TOKEN_URL = f"{KC}/realms/warden/protocol/openid-connect/token"

http = httpx.Client(timeout=15)


def user_token(name: str) -> str:
    r = http.post(
        TOKEN_URL,
        data={
            "grant_type": "password",
            "client_id": "warden-dev-cli",
            "username": name,
            "password": PW,
        },
    )
    r.raise_for_status()
    return str(r.json()["access_token"])


def agent_token(client_id: str) -> str:
    r = http.post(
        TOKEN_URL,
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": SECRETS[client_id],
        },
    )
    r.raise_for_status()
    return str(r.json()["access_token"])


def propose(agent: str, user: str, tool: str, params: dict[str, object]) -> httpx.Response:
    return http.post(
        f"{CORE}/v1/actions/propose",
        json={"tool": tool, "params": params},
        headers={"Authorization": f"Bearer {agent}", "X-Warden-User-Token": user},
    )


def show(step: str, r: httpx.Response) -> None:
    body = r.json()
    decision = body.get("decision", {})
    reasons = "; ".join(decision.get("reasons", [])) or "-"
    extra = f"{body['result'].get('count')} rows" if "result" in body else reasons
    print(f"{step:<55} HTTP {r.status_code}  {extra}  trace={body.get('trace_id', '')[:12]}")


def main() -> int:
    anita, sara = user_token("anita"), user_token("sara")
    finance = agent_token("agent-finance-assistant")
    research = agent_token("agent-research-assistant")
    admin = {"Authorization": f"Bearer {sara}"}

    show(
        "1. finance-assistant reads EU customers (anita)",
        propose(finance, anita, "query_customers", {"region": "EU", "limit": 3}),
    )
    show(
        "2. research-assistant tries the customer DB",
        propose(research, anita, "query_customers", {"region": "EU"}),
    )
    r = http.post(
        f"{CORE}/v1/admin/agents/finance-assistant/transition",
        json={"to": "suspended", "reason": "demo: incident drill"},
        headers=admin,
    )
    status = r.json().get("status")
    print(f"{'3. sara suspends finance-assistant':<55} HTTP {r.status_code}  status={status}")
    show(
        "4. finance-assistant tries again",
        propose(finance, anita, "query_customers", {"region": "EU"}),
    )
    r = http.post(
        f"{CORE}/v1/admin/agents/finance-assistant/transition",
        json={"to": "active", "reason": "demo: drill over"},
        headers=admin,
    )
    status = r.json().get("status")
    print(f"{'5. sara reactivates finance-assistant':<55} HTTP {r.status_code}  status={status}")
    print("\nNow run: make audit-verify   (and open Jaeger at http://localhost:16686)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
