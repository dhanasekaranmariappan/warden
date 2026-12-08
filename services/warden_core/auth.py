"""Validate Keycloak (or any OIDC) access tokens and build the principal.

- An AGENT calls the gateway with its own client-credentials token (Authorization header).
  Its identity is the token's `azp` (the Keycloak client id), matched to the registry.
- The USER it acts for is passed in X-Warden-User-Token and validated the same way.
- Admin calls carry a user token with the governance_admin role.
Any problem -> AuthError -> 401. No token is ever logged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

import jwt


class AuthError(Exception):
    pass


class KeySource(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> Any: ...


@dataclass(frozen=True)
class UserIdentity:
    sub: str
    username: str
    roles: list[str] = field(default_factory=list)

    def to_policy(self) -> dict[str, Any]:
        return {"sub": self.sub, "username": self.username, "roles": self.roles}


class TokenVerifier:
    def __init__(self, *, issuer: str, audience: str, keys: KeySource) -> None:
        self._issuer = issuer
        self._audience = audience
        self._keys = keys

    @classmethod
    def from_jwks_url(cls, *, issuer: str, audience: str, jwks_url: str) -> TokenVerifier:
        return cls(issuer=issuer, audience=audience, keys=jwt.PyJWKClient(jwks_url, lifespan=300))

    def claims(self, token: str) -> dict[str, Any]:
        try:
            key = self._keys.get_signing_key_from_jwt(token).key  # PyJWK -> public key
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["RS256", "ES256"],
                audience=self._audience,
                issuer=self._issuer,
                options={"require": ["exp", "iat", "iss", "sub"]},
            )
        except (jwt.PyJWTError, jwt.PyJWKClientError) as exc:
            raise AuthError(f"invalid token: {type(exc).__name__}") from exc
        return claims

    def user(self, token: str) -> UserIdentity:
        c = self.claims(token)
        roles = c.get("realm_access", {}).get("roles", [])
        return UserIdentity(
            sub=str(c["sub"]),
            username=str(c.get("preferred_username", c["sub"])),
            roles=[str(r) for r in roles],
        )

    def agent_client_id(self, token: str) -> str:
        """The calling client's id. Only service-account (agent) tokens are accepted here."""
        c = self.claims(token)
        client_id = c.get("azp") or c.get("client_id")
        if not client_id or not str(client_id).startswith("agent-"):
            raise AuthError("caller is not an agent client")
        return str(client_id)


def bearer(header: str | None) -> str:
    if not header or not header.lower().startswith("bearer "):
        raise AuthError("missing bearer token")
    return header.split(" ", 1)[1].strip()
