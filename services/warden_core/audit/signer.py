"""Signing of audit entry hashes.

Production and the local stack sign with OpenBao's transit engine, so the private
key never leaves OpenBao and the application cannot forge signatures offline.
LocalEd25519Signer exists for tests and offline development only.
"""

from __future__ import annotations

import base64
from typing import Protocol

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class SigningError(RuntimeError):
    """The signer could not sign or verify. Callers must fail closed."""


class Signer(Protocol):
    def sign(self, message: str) -> tuple[str, int]:
        """Return (signature, key_version) for the message."""
        ...

    def verify(self, message: str, signature: str) -> bool: ...


def _b64(message: str) -> str:
    return base64.b64encode(message.encode()).decode()


class OpenBaoTransitSigner:
    """Signs with an OpenBao (or Vault) transit key, e.g. type ed25519."""

    def __init__(self, addr: str, token: str, key: str, timeout: float = 2.0) -> None:
        self._client = httpx.Client(
            base_url=addr.rstrip("/"), headers={"X-Vault-Token": token}, timeout=timeout
        )
        self._key = key

    def _post(self, path: str, body: dict[str, str]) -> dict[str, object]:
        try:
            resp = self._client.post(path, json=body)
            resp.raise_for_status()
            data = resp.json()["data"]
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise SigningError(f"OpenBao transit call failed: {exc}") from exc
        if not isinstance(data, dict):
            raise SigningError("OpenBao returned an unexpected response")
        return data

    def sign(self, message: str) -> tuple[str, int]:
        data = self._post(f"/v1/transit/sign/{self._key}", {"input": _b64(message)})
        signature = str(data["signature"])  # format: vault:v<version>:<base64>
        try:
            version = int(signature.split(":")[1].lstrip("v"))
        except (IndexError, ValueError) as exc:
            raise SigningError(f"Unexpected signature format: {signature!r}") from exc
        return signature, version

    def verify(self, message: str, signature: str) -> bool:
        if not signature.startswith("vault:"):
            return False
        data = self._post(
            f"/v1/transit/verify/{self._key}", {"input": _b64(message), "signature": signature}
        )
        return data.get("valid") is True


class LocalEd25519Signer:
    """In-process Ed25519 signer for tests and offline development. Not for production."""

    PREFIX = "local:v1:"

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        self._key = private_key or Ed25519PrivateKey.generate()

    def sign(self, message: str) -> tuple[str, int]:
        sig = self._key.sign(message.encode())
        return self.PREFIX + base64.b64encode(sig).decode(), 1

    def verify(self, message: str, signature: str) -> bool:
        if not signature.startswith(self.PREFIX):
            return False
        try:
            raw = base64.b64decode(signature[len(self.PREFIX) :], validate=True)
            self._key.public_key().verify(raw, message.encode())
        except (InvalidSignature, ValueError):
            return False
        return True
