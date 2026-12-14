"""Signed delegation chains (X-Warden-Chain)."""

from __future__ import annotations

import time
from typing import Any

import jwt
import pytest
from warden_core.services.delegation import AUDIENCE, ISSUER, ChainError, ChainSigner

SECRET = "s" * 40
CHAIN = [{"type": "user", "id": "u-anita"}, {"type": "agent", "id": "research-assistant"}]


def _raw(**overrides: Any) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + 60,
        "sub": "u-anita",
        "chain": CHAIN,
        "to": "finance-assistant",
        **overrides,
    }
    return jwt.encode(claims, SECRET, algorithm="HS256")


def test_round_trip() -> None:
    s = ChainSigner(SECRET)
    grant = s.mint(user_sub="u-anita", chain=CHAIN, to_agent="finance-assistant")
    assert s.verify(grant.token, caller_agent_id="finance-assistant", user_sub="u-anita") == CHAIN
    assert grant.expires_in == 300


def test_lifetime_is_capped_at_five_minutes() -> None:
    assert (
        ChainSigner(SECRET, ttl=3600).mint(user_sub="u", chain=CHAIN, to_agent="b").expires_in
        == 300
    )
    with pytest.raises(ChainError, match="lifetime"):
        ChainSigner(SECRET).verify(
            _raw(exp=int(time.time()) + 3600),
            caller_agent_id="finance-assistant",
            user_sub="u-anita",
        )


def test_short_secrets_are_refused() -> None:
    with pytest.raises(ValueError):
        ChainSigner("short")


@pytest.mark.parametrize(
    "chain",
    [
        [],
        [{"type": "user", "id": "u-anita"}],
        [{"type": "user", "id": "u-bob"}, {"type": "agent", "id": "a"}],
        [{"type": "user", "id": "u-anita"}, {"type": "user", "id": "u-x"}],
        [{"type": "user", "id": "u-anita"}, {"type": "agent", "id": "a", "status": "active"}],
        "u-anita>a",
    ],
)
def test_malformed_chains_are_refused_even_when_signed(chain: Any) -> None:
    with pytest.raises(ChainError, match="malformed"):
        ChainSigner(SECRET).verify(
            _raw(chain=chain), caller_agent_id="finance-assistant", user_sub="u-anita"
        )


def test_expired_and_wrong_audience_are_refused() -> None:
    s = ChainSigner(SECRET)
    with pytest.raises(ChainError):
        s.verify(
            _raw(exp=int(time.time()) - 5), caller_agent_id="finance-assistant", user_sub="u-anita"
        )
    with pytest.raises(ChainError):
        s.verify(_raw(aud="tool-runner"), caller_agent_id="finance-assistant", user_sub="u-anita")
