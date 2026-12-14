"""Network isolation check, run INSIDE the agent-runtime container (M4 acceptance):

    docker compose exec agent-runtime python -m agent_runtime.netcheck

Agents may reach only the gateway, the model-gateway, Keycloak's token endpoint and the
telemetry collector. Postgres, OPA, OpenBao, the tool-runner and the mail server must be
unreachable (no route, no DNS name, or refused). Exit code 1 if any rule is broken.
"""

from __future__ import annotations

import socket
import sys

MUST_FAIL = [
    ("postgres", 5432),
    ("opa", 8181),
    ("openbao", 8200),
    ("tool-runner", 8090),
    ("mailpit", 1025),
]
MUST_PASS = [("warden-core", 8000), ("model-gateway", 4000), ("keycloak", 8080)]


def reachable(host: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "connected"
    except socket.gaierror:
        return False, "no such host on this network"
    except OSError as exc:
        return False, type(exc).__name__


def main() -> int:
    failures = 0
    for (host, port), expect in [(t, False) for t in MUST_FAIL] + [(t, True) for t in MUST_PASS]:
        ok, how = reachable(host, port)
        good = ok == expect
        failures += not good
        want = "reachable" if expect else "blocked"
        print(f"{'PASS' if good else 'FAIL'}  {host}:{port:<5}  want {want:<9}  got: {how}")
    print("network isolation OK" if not failures else f"{failures} rule(s) broken")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
