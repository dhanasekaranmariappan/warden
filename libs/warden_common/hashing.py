"""Canonical hashing used by the audit log and the approval flow.

See docs/ARCHITECTURE.md section 5.1:
  entry_hash = sha256(bytes.fromhex(prev_hash) + JCS(canonical_entry)).hexdigest()

JCS = RFC 8785 JSON Canonicalization Scheme, so the same logical JSON always
produces the same bytes regardless of key order or whitespace.
"""

from __future__ import annotations

import hashlib
from typing import Any

import rfc8785

GENESIS_HASH = "0" * 64


def canonical_bytes(value: Any) -> bytes:
    """Serialise a JSON-compatible value with RFC 8785 (JCS)."""
    return rfc8785.dumps(value)


def params_sha256(params: dict[str, Any]) -> str:
    """Hash of a tool call's parameters. An approval is bound to this exact value."""
    return hashlib.sha256(canonical_bytes(params)).hexdigest()


def audit_hash(prev_hash: str, canonical_entry: dict[str, Any]) -> str:
    """Chain hash for one audit entry, linked to the previous entry's hash."""
    if len(prev_hash) != 64:
        raise ValueError("prev_hash must be a 64-character hex SHA-256 digest")
    prev = bytes.fromhex(prev_hash)
    return hashlib.sha256(prev + canonical_bytes(canonical_entry)).hexdigest()


def verify_chain(entries: list[dict[str, Any]]) -> int | None:
    """Return the index of the first broken entry, or None if the chain is intact.

    Each entry must contain "prev_hash", "entry_hash" and "canonical" (the dict
    that was hashed). Signature checks live in the audit service (M1).
    """
    expected_prev = GENESIS_HASH
    for i, entry in enumerate(entries):
        if entry["prev_hash"] != expected_prev:
            return i
        if audit_hash(entry["prev_hash"], entry["canonical"]) != entry["entry_hash"]:
            return i
        expected_prev = entry["entry_hash"]
    return None
