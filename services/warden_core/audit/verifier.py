"""Recompute the whole audit chain and check every signature.

Detects: an edited row (hash mismatch), a deleted row (gap in seq), a re-ordered or
inserted row (prev_hash mismatch), a forged signature, and, with exported checkpoints,
a truncated tail or a fully rewritten chain.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import psycopg
from warden_common.hashing import GENESIS_HASH, audit_hash

from warden_core.audit.signer import Signer
from warden_core.audit.writer import canonical_entry


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    first_broken_seq: int | None = None
    reason: str = ""

    def __str__(self) -> str:
        if self.ok:
            return f"OK: {self.checked} entries verified, chain intact"
        return f"BROKEN at seq {self.first_broken_seq}: {self.reason} ({self.checked} checked)"


def load_checkpoints(path: Path) -> dict[int, str]:
    if not path.exists():
        return {}
    out: dict[int, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            cp = json.loads(line)
            out[int(cp["seq"])] = str(cp["entry_hash"])
    return out


def verify_chain(dsn: str, signer: Signer, checkpoints_path: Path | None = None) -> VerifyResult:
    checkpoints = load_checkpoints(checkpoints_path) if checkpoints_path else {}
    expected_seq, expected_prev, checked = 1, GENESIS_HASH, 0

    def broken(seq: int, reason: str) -> VerifyResult:
        return VerifyResult(False, checked, seq, reason)

    with psycopg.connect(dsn) as conn, conn.cursor(name="audit_verify") as cur:
        cur.itersize = 1000
        cur.execute(
            """SELECT seq, ts, event_type, trace_id, agent_id, actor_sub, payload,
                      prev_hash, entry_hash, signature
               FROM audit_log ORDER BY seq"""
        )
        for row in cur:
            seq, ts, event_type, trace_id, agent_id, actor_sub, payload, prev, ehash, sig = row
            if seq != expected_seq:
                return broken(expected_seq, f"entry missing (next present seq is {seq})")
            if prev != expected_prev:
                return broken(seq, "prev_hash does not link to the previous entry")
            entry = canonical_entry(
                seq=seq,
                ts=ts,
                event_type=event_type,
                trace_id=trace_id,
                agent_id=agent_id,
                actor_sub=actor_sub,
                payload=payload,
            )
            if audit_hash(prev, entry) != ehash:
                return broken(seq, "content changed after it was written (hash mismatch)")
            if not signer.verify(ehash, sig):
                return broken(seq, "signature is not valid for this entry")
            if seq in checkpoints and checkpoints[seq] != ehash:
                return broken(seq, "differs from the exported checkpoint (history rewritten)")
            checked += 1
            expected_seq, expected_prev = seq + 1, ehash

    if checkpoints and max(checkpoints) >= expected_seq:
        return broken(expected_seq, f"log ends early; checkpoint exists for seq {max(checkpoints)}")
    return VerifyResult(True, checked)
