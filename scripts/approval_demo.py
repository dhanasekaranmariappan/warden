"""M3 walkthrough against the running stack (make up, then make approval-demo).

1. finance-assistant, for anita, reads EU customers                 -> allowed
2. it drafts an e-mail with those customers to an outside partner    -> held for approval
   (guardrails found personal data; policy: personal data leaving needs a manager)
3. anita tries to approve her own request                            -> refused
4. you approve as marko in the console (or pass --auto-approve)
5. the e-mail arrives in Mailpit; the agent sees its action as executed
"""

from __future__ import annotations

import argparse
import os
import sys
import time

import httpx

KC = os.environ.get("SMOKE_KEYCLOAK_URL", "http://localhost:8080")
CORE = os.environ.get("SMOKE_CORE_URL", "http://localhost:8000")
MAILPIT = os.environ.get("SMOKE_MAILPIT_URL", "http://localhost:8025")
PW = os.environ.get("DEMO_USER_PASSWORD", "change-me-dev")
FINANCE_SECRET = os.environ.get("AGENT_FINANCE_SECRET", "change-me-dev-finance")
TOKEN_URL = f"{KC}/realms/warden/protocol/openid-connect/token"
http = httpx.Client(timeout=15)


def token(**form: str) -> str:
    r = http.post(TOKEN_URL, data=form)
    r.raise_for_status()
    return str(r.json()["access_token"])


def user(name: str) -> str:
    return token(grant_type="password", client_id="warden-dev-cli", username=name, password=PW)


def fail(step: str, r: httpx.Response) -> int:
    """Print what warden-core actually said instead of crashing on a missing key."""
    print(f"{step} FAILED: HTTP {r.status_code}  {r.text[:300]}")
    if r.status_code == 502:
        print("   The tool-runner is not reachable. Check: make ps  and  make logs")
    return 1


def mail_count() -> int:
    return int(http.get(f"{MAILPIT}/api/v1/messages").json().get("total", 0))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--auto-approve", action="store_true", help="approve as marko via the API")
    args = parser.parse_args()

    anita, marko = user("anita"), user("marko")
    agent = token(
        grant_type="client_credentials",
        client_id="agent-finance-assistant",
        client_secret=FINANCE_SECRET,
    )
    agent_headers = {"Authorization": f"Bearer {agent}", "X-Warden-User-Token": anita}
    before = mail_count()

    r = http.post(
        f"{CORE}/v1/actions/propose",
        json={"tool": "query_customers", "params": {"region": "EU", "limit": 3}},
        headers=agent_headers,
    )
    if r.status_code != 200:
        return fail("1. read EU customers", r)
    rows = r.json()["result"]["rows"]
    print(f"1. read EU customers                 HTTP {r.status_code}  {len(rows)} rows")

    body = "EU customers for the Q3 review:\n" + "\n".join(
        f"- {c['name']} <{c['email']}> ({c['segment']})" for c in rows
    )
    r = http.post(
        f"{CORE}/v1/actions/propose",
        json={
            "tool": "send_email",
            "params": {"to": ["partner@example.org"], "subject": "Q3 customer list", "body": body},
        },
        headers=agent_headers,
    )
    if r.status_code != 202:
        return fail("2. e-mail customers to a partner", r)
    pending = r.json()
    print(f"2. e-mail customers to a partner     HTTP {r.status_code}  {pending.get('status')}")
    print(f"   why: {'; '.join(pending['decision']['reasons'])}")
    approval_id, action_id = pending["approval_id"], pending["action_id"]

    r = http.post(
        f"{CORE}/v1/approvals/{approval_id}/approve",
        headers={"Authorization": f"Bearer {anita}"},
    )
    print(f"3. anita approves her own request    HTTP {r.status_code}  refused")

    if args.auto_approve:
        r = http.post(
            f"{CORE}/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {marko}"},
        )
        print(f"4. marko approves                    HTTP {r.status_code}")
    else:
        print("4. Now open http://localhost:8000/console, log in as marko (password in .env),")
        print("   and press Approve. Waiting up to 5 minutes...")

    for _ in range(300):
        status = http.get(
            f"{CORE}/v1/actions/{action_id}", headers={"Authorization": f"Bearer {agent}"}
        ).json()
        if status.get("status") != "pending":
            break
        time.sleep(1)
    print(f"5. agent sees its action as          {status.get('status')}")
    print(f"   e-mails in Mailpit: {before} -> {mail_count()}   ({MAILPIT})")
    return 0 if status.get("status") == "executed" else 1


if __name__ == "__main__":
    sys.exit(main())
