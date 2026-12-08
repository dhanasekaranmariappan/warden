"""Tamper-evident audit log: append-only, hash-chained, signed (ARCHITECTURE 5.1)."""

from warden_core.audit.signer import (
    LocalEd25519Signer,
    OpenBaoTransitSigner,
    Signer,
    SigningError,
)
from warden_core.audit.verifier import VerifyResult, verify_chain
from warden_core.audit.writer import AuditEntry, AuditWriter

__all__ = [
    "AuditEntry",
    "AuditWriter",
    "LocalEd25519Signer",
    "OpenBaoTransitSigner",
    "Signer",
    "SigningError",
    "VerifyResult",
    "verify_chain",
]
