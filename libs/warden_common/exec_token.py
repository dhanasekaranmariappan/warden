"""Per-execution tokens: warden-core -> tool-runner (ARCHITECTURE 3.4).

The tool-runner only executes a call that carries a token minted by the gateway for
THIS action, THIS tool and THESE exact parameters, valid for at most 60 seconds.
An agent that reaches the runner directly has no token, so nothing runs.
"""

from __future__ import annotations

import time
from typing import Any

import jwt

AUDIENCE = "tool-runner"
ISSUER = "warden-core"
MAX_TTL_SECONDS = 60


class ExecTokenError(Exception):
    pass


def mint(secret: str, *, action_id: str, tool: str, params_sha256: str, ttl: int = 30) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + min(ttl, MAX_TTL_SECONDS),
        "action_id": action_id,
        "tool": tool,
        "params_sha256": params_sha256,
    }
    return jwt.encode(claims, secret, algorithm="HS256")


def verify(
    secret: str, token: str, *, action_id: str, tool: str, params_sha256: str
) -> dict[str, Any]:
    try:
        claims: dict[str, Any] = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iat", "action_id", "tool", "params_sha256"]},
        )
    except jwt.PyJWTError as exc:
        raise ExecTokenError(f"invalid execution token: {exc}") from exc
    if claims["exp"] - claims["iat"] > MAX_TTL_SECONDS:
        raise ExecTokenError("execution token lifetime too long")
    for key, expected in (
        ("action_id", action_id),
        ("tool", tool),
        ("params_sha256", params_sha256),
    ):
        if claims[key] != expected:
            raise ExecTokenError(f"execution token is not for this {key}")
    return claims
