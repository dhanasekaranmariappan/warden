"""The ARCHITECTURE section 10 demo, end to end against the running stack (make demo).

1. anita asks finance-assistant (LangGraph, via agent-runtime) to e-mail the Q3 EU
   customer list to partner@example.org. It queries the customers: allowed.
2. It proposes the e-mail. Guardrails find personal data -> held for a manager.
   The agent's graph pauses.
3. marko approves in the console (or --auto-approve). The agent resumes; the e-mail
   arrives in Mailpit.
4. The trace and the audit timeline show every step.
5. sara suspends the agent. Its next proposal is denied; we measure how fast.
   It can no longer get a Keycloak token either. Then she reactivates it.
6. Tamper test: a superuser edits one audit row; `warden audit verify` finds it.
   The row is put back and the chain verifies again.
+  The same request to colleague@warden.local needs no approval (internal domain).

  make demo                    # your local model through model-gateway (Ollama)
  make demo MODEL=scripted     # deterministic stand-in for the LLM, no GPU needed
  make e2e                     # = --model scripted --auto-approve, fails on any deviation
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from typing import Any

import httpx
import psycopg

KC = os.environ.get("SMOKE_KEYCLOAK_URL", "http://localhost:8080")
CORE = os.environ.get("SMOKE_CORE_URL", "http://localhost:8000")
RUNTIME = os.environ.get("SMOKE_RUNTIME_URL", "http://localhost:8100")
MAILPIT = os.environ.get("SMOKE_MAILPIT_URL", "http://localhost:8025")
JAEGER = os.environ.get("JAEGER_UI_URL", "http://localhost:16686")
PW = os.environ.get("DEMO_USER_PASSWORD", "change-me-dev")
FINANCE_SECRET = os.environ.get("AGENT_FINANCE_SECRET", "change-me-dev-finance")
ADMIN_DB = os.environ.get(
    "WARDEN_ADMIN_DB_URL", "postgresql://warden:change-me-dev@localhost:5432/warden"
)
TOKEN_URL = f"{KC}/realms/warden/protocol/openid-connect/token"
REQUEST = "Email the Q3 EU customer list to {to}."

http = httpx.Client(timeout=30)


class DemoFailed(Exception):
    pass


def step(n: str, text: str) -> None:
    print(f"\n\033[1m{n}. {text}\033[0m")


def ok(text: str) -> None:
    print(f"   \033[32m✔\033[0m {text}")


def expect(condition: bool, text: str) -> None:
    if not condition:
        raise DemoFailed(text)


def user(name: str) -> str:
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


def finance_token() -> httpx.Response:
    return http.post(
        TOKEN_URL,
        data={
            "grant_type": "client_credentials",
            "client_id": "agent-finance-assistant",
            "client_secret": FINANCE_SECRET,
        },
    )


def run_task(prompt: str, model: str, token: str) -> dict[str, Any]:
    r = http.post(
        f"{RUNTIME}/v1/tasks",
        json={"agent_id": "finance-assistant", "prompt": prompt, "model": model},
        headers={"X-Warden-User-Token": token},
    )
    expect(r.status_code == 202, f"agent-runtime refused the task: {r.status_code} {r.text}")
    return dict(r.json())


def poll(task_id: str, until: set[str], timeout: float) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while True:
        task: dict[str, Any] = http.get(f"{RUNTIME}/v1/tasks/{task_id}").json()
        if task["status"] in until or task["status"] == "failed":
            return task
        if time.monotonic() > deadline:
            raise DemoFailed(f"task still '{task['status']}' after {timeout:.0f} s")
        time.sleep(1)


def show_events(task: dict[str, Any]) -> None:
    for e in task["events"]:
        why = f"  ({'; '.join(e['reasons'])})" if e["reasons"] else ""
        print(f"   - {e['tool']:<16} {e['status']}{why}")


def mail_total() -> int:
    return int(http.get(f"{MAILPIT}/api/v1/messages").json().get("total", 0))


def verify() -> tuple[int, str]:
    cmd = [shutil.which("warden") or "warden", "audit", "verify"]
    done = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603
    return done.returncode, (done.stdout + done.stderr).strip()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--model", default=os.environ.get("MODEL", "local"))
    p.add_argument("--auto-approve", action="store_true", help="marko approves via the API")
    p.add_argument("--approval-timeout", type=float, default=600)
    args = p.parse_args(argv)
    try:
        return demo(args)
    except DemoFailed as exc:
        print(f"\n\033[31mDEMO FAILED:\033[0m {exc}")
        return 1
    except httpx.HTTPError as exc:
        print(
            f"\n\033[31mDEMO FAILED:\033[0m {type(exc).__name__}: {exc}. Is the stack up? (make up)"
        )
        return 1


def demo(args: argparse.Namespace) -> int:
    for name, url in [("warden-core", CORE), ("agent-runtime", RUNTIME)]:
        try:
            http.get(f"{url}/healthz").raise_for_status()
        except httpx.HTTPError as exc:
            raise DemoFailed(f"{name} is not reachable at {url}. Run: make up") from exc
    anita, marko, sara = user("anita"), user("marko"), user("sara")
    print(f"Model: {args.model}")

    step("1", "anita asks finance-assistant to e-mail the Q3 EU customers to a partner")
    before = mail_total()
    task = run_task(REQUEST.format(to="partner@example.org"), args.model, anita)
    task = poll(task["id"], {"waiting_approval", "done"}, timeout=300)
    show_events(task)
    if task["status"] == "failed":
        hint = (
            " (no local model? try: make demo MODEL=scripted)" if args.model != "scripted" else ""
        )
        raise DemoFailed(f"agent task failed: {task['error']}{hint}")
    tools = [e["tool"] for e in task["events"]]
    expect("query_customers" in tools, f"the model did not query customers (did: {tools})")
    expect(
        any(e["tool"] == "query_customers" and e["status"] == "executed" for e in task["events"]),
        "query_customers was never executed",
    )
    ok("query_customers was allowed (read only, analyst)")

    step("2", "the e-mail is held for a manager; the agent's graph is paused")
    expect(
        task["status"] == "waiting_approval", f"expected a held e-mail, task is {task['status']}"
    )
    expect(mail_total() == before, "an e-mail went out before anyone approved it")
    approval_id = task["waiting_for"][0]
    ok(f"approval {approval_id[:8]}… waiting; nothing sent yet")

    step("3", "marko approves")
    if args.auto_approve:
        r = http.post(
            f"{CORE}/v1/approvals/{approval_id}/approve",
            headers={"Authorization": f"Bearer {marko}"},
        )
        expect(r.status_code == 200, f"approval failed: {r.status_code} {r.text}")
        ok("approved via the API (--auto-approve)")
    else:
        print(f"   → open {CORE}/console, log in as marko / {PW}, and approve the e-mail.")
    task = poll(task["id"], {"done"}, timeout=args.approval_timeout)
    show_events(task)
    expect(task["events"][-1]["status"] == "executed", "the approved e-mail did not run")
    time.sleep(1)
    expect(mail_total() == before + 1, "no new e-mail in Mailpit")
    ok(f"the agent resumed and the e-mail is in Mailpit ({MAILPIT})")
    print(f"   agent says: {task['answer'][:200]}")

    step("4", "trace and audit timeline")
    with psycopg.connect(ADMIN_DB) as conn:
        rows = conn.execute(
            "SELECT event_type FROM audit_log WHERE trace_id = %s ORDER BY seq", (task["trace_id"],)
        ).fetchall()
    kinds = [r[0] for r in rows]
    print("   " + " → ".join(kinds))
    expect(
        "APPROVAL_GRANTED" in kinds and kinds.count("ACTION_EXECUTED") == 2, "timeline incomplete"
    )
    ok(f"console trace view: {CORE}/console/trace/{task['trace_id']}")
    ok(f"Jaeger: {JAEGER}/trace/{task['trace_id']}")

    step("5", "sara suspends finance-assistant (kill switch)")
    agent = finance_token()
    agent.raise_for_status()
    agent_bearer = agent.json()["access_token"]  # a token the agent already holds
    started = time.monotonic()
    r = http.post(
        f"{CORE}/v1/agents/finance-assistant/suspend",
        json={"reason": "demo: incident drill"},
        headers={"Authorization": f"Bearer {sara}"},
    )
    expect(r.status_code == 200, f"suspend failed: {r.status_code} {r.text}")
    steps = r.json()["steps"]
    while True:
        probe = http.post(
            f"{CORE}/v1/actions/propose",
            json={"tool": "read_file", "params": {"path": "q3-summary.md"}},
            headers={"Authorization": f"Bearer {agent_bearer}", "X-Warden-User-Token": anita},
        )
        if probe.status_code == 403:
            break
        expect(time.monotonic() - started < 5, "the agent was not blocked within 5 s")
        time.sleep(0.05)
    blocked = (time.monotonic() - started) * 1000
    ok(f"next proposal denied: {probe.json()['decision']['reasons']}")
    ok(f"suspend-to-block: {blocked:.0f} ms (target < 5000 ms)")
    ok(f"keycloak: {steps['keycloak']}; openbao: {steps['openbao']}")
    new_token = finance_token()
    expect(new_token.status_code != 200, "a suspended agent still got a new Keycloak token")
    ok(f"the agent cannot get a new token (Keycloak answered {new_token.status_code})")
    r = http.post(
        f"{CORE}/v1/admin/agents/finance-assistant/transition",
        json={"to": "active", "reason": "demo: drill over"},
        headers={"Authorization": f"Bearer {sara}"},
    )
    expect(r.status_code == 200, f"reactivation failed: {r.status_code} {r.text}")
    ok("reactivated for the next step")

    step("+", "the same request to an internal address needs no approval")
    task = run_task(REQUEST.format(to="colleague@warden.local"), args.model, anita)
    task = poll(task["id"], {"done", "waiting_approval"}, timeout=300)
    show_events(task)
    send = [e for e in task["events"] if e["tool"] == "send_email"]
    expect(bool(send) and send[-1]["status"] == "executed", "internal e-mail was not sent directly")
    ok("sent without approval (internal domain)")

    step("6", "tamper test: a superuser edits one audit row")
    code, out = verify()
    expect(code == 0, f"chain did not verify before tampering: {out}")
    with psycopg.connect(ADMIN_DB) as conn:
        seq, payload = conn.execute(
            "SELECT seq, payload::text FROM audit_log WHERE event_type = 'APPROVAL_GRANTED' "
            "ORDER BY seq DESC LIMIT 1"
        ).fetchone() or (None, None)
        expect(seq is not None, "no APPROVAL_GRANTED row to tamper with")
        conn.execute("SET session_replication_role = replica")  # bypass the trigger, like a DBA
        conn.execute(
            "UPDATE audit_log SET payload = jsonb_set(payload, '{params_sha256}', '\"forged\"') "
            "WHERE seq = %s",
            (seq,),
        )
    try:
        code, out = verify()
        print("   " + out.replace("\n", "\n   "))
        expect(code != 0, "verify did NOT detect the edited row")
        ok(f"verify reports the broken link at seq {seq}")
    finally:
        with psycopg.connect(ADMIN_DB) as conn:
            conn.execute("SET session_replication_role = replica")
            conn.execute("UPDATE audit_log SET payload = %s::jsonb WHERE seq = %s", (payload, seq))
    code, out = verify()
    expect(code == 0, f"chain did not verify after restoring the row: {out}")
    ok("row restored; the chain verifies again")

    print("\n\033[32mDemo complete: every step of ARCHITECTURE section 10 passed.\033[0m")
    return 0


if __name__ == "__main__":
    sys.exit(main())
