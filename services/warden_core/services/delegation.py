"""Delegation chains (ARCHITECTURE 4.4): agent A calls agent B on behalf of user U.

MVP mechanism (RFC 8693 token exchange is on the roadmap):
  1. A asks warden-core for a grant: POST /v1/delegations {to_agent: B}, with its own
     token and U's token (and its own X-Warden-Chain if A was itself delegated to).
  2. warden-core checks that A and B are registered and active, audits
     DELEGATION_GRANTED and returns a short-lived chain token it signed:
       {sub: U, chain: [user U, agent A], to: B, exp <= 5 min}
  3. B sends that token as X-Warden-Chain with every proposal it makes for this task.
  4. The gateway verifies it (signature, expiry, B is the caller, U is the user) and puts
     [U, A, B] into the policy input, each agent with its CURRENT registry status and
     allow-list. Policy then requires every agent in the chain to be active and allowed
     to use the tool, so delegation can never give an agent more than its caller has.
The token only carries ids. Statuses and allow-lists are always read fresh.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt

ISSUER = "warden-core"
AUDIENCE = "warden-chain"
MAX_TTL_SECONDS = 300


class ChainError(Exception):
    pass


@dataclass(frozen=True)
class Grant:
    token: str
    grant_id: str
    chain: list[dict[str, str]]
    expires_in: int


class ChainSigner:
    def __init__(self, secret: str, ttl: int = MAX_TTL_SECONDS) -> None:
        if len(secret) < 32:
            raise ValueError("chain secret must be at least 32 characters")
        self._secret = secret
        self._ttl = min(ttl, MAX_TTL_SECONDS)

    def mint(self, *, user_sub: str, chain: list[dict[str, str]], to_agent: str) -> Grant:
        now = int(time.time())
        grant_id = str(uuid.uuid4())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "iat": now,
            "exp": now + self._ttl,
            "jti": grant_id,
            "sub": user_sub,
            "chain": chain,
            "to": to_agent,
        }
        return Grant(
            jwt.encode(claims, self._secret, algorithm="HS256"), grant_id, chain, self._ttl
        )

    def verify(self, token: str, *, caller_agent_id: str, user_sub: str) -> list[dict[str, str]]:
        """The chain BEFORE the caller: [user, agent A, ...]. Raises ChainError."""
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "iat", "sub", "chain", "to"]},
            )
        except jwt.PyJWTError as exc:
            raise ChainError(f"invalid delegation chain: {type(exc).__name__}") from exc
        if claims["exp"] - claims["iat"] > MAX_TTL_SECONDS:
            raise ChainError("invalid delegation chain: lifetime too long")
        if claims["to"] != caller_agent_id:
            raise ChainError("invalid delegation chain: it was granted to another agent")
        if claims["sub"] != user_sub:
            raise ChainError("invalid delegation chain: it was granted for another user")
        chain = claims["chain"]
        if (
            not isinstance(chain, list)
            or len(chain) < 2
            or chain[0] != {"type": "user", "id": user_sub}
            or any(not isinstance(link, dict) or set(link) != {"type", "id"} for link in chain)
            or any(link["type"] != "agent" for link in chain[1:])
        ):
            raise ChainError("invalid delegation chain: malformed")
        return [{"type": str(link["type"]), "id": str(link["id"])} for link in chain]
