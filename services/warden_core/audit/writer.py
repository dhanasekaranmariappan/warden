"""Append entries to the audit log, one serialised hash chain.

Every append happens in ONE transaction:
  advisory lock -> read last (seq, hash) -> build canonical entry -> JCS hash
  -> sign (OpenBao) -> INSERT -> commit.
If signing or anything else fails, the transaction rolls back and nothing is written
(fail closed). The advisory lock guarantees exactly one chain under concurrency.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
from psycopg.types.json import Jsonb
from warden_common.hashing import GENESIS_HASH, audit_hash

from warden_core.audit.signer import Signer

# Any constant works; it only has to be the same for every writer of this database.
AUDIT_LOCK_KEY = 0x57415244454E  # "WARDEN"


def format_ts(ts: datetime) -> str:
    """RFC 3339 UTC with microseconds: the exact string that is hashed."""
    return ts.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_entry(
    *,
    seq: int,
    ts: datetime,
    event_type: str,
    trace_id: str | None,
    agent_id: str | None,
    actor_sub: str | None,
    payload: dict[str, Any],
) -> dict[str, Any]:
    return {
        "seq": seq,
        "ts": format_ts(ts),
        "event_type": event_type,
        "trace_id": trace_id,
        "agent_id": agent_id,
        "actor_sub": actor_sub,
        "payload": payload,
    }


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    ts: datetime
    event_type: str
    entry_hash: str
    prev_hash: str
    signature: str
    key_version: int


class AuditWriter:
    def __init__(
        self,
        dsn: str,
        signer: Signer,
        *,
        checkpoint_every: int = 100,
        checkpoint_path: Path | None = None,
        on_append: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self._dsn = dsn
        self._on_append = on_append  # e.g. metrics; called after the commit
        self._signer = signer
        self._checkpoint_every = checkpoint_every
        self._checkpoint_path = checkpoint_path

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        trace_id: str | None = None,
        agent_id: str | None = None,
        actor_sub: str | None = None,
    ) -> AuditEntry:
        # Round-trip through JSON so what we hash is exactly what Postgres returns later.
        payload = json.loads(json.dumps(payload, allow_nan=False))
        ts = datetime.now(UTC)

        with psycopg.connect(self._dsn) as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_KEY,))
            last = conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = last[0] + 1 if last else 1
            prev_hash = last[1] if last else GENESIS_HASH

            entry = canonical_entry(
                seq=seq,
                ts=ts,
                event_type=event_type,
                trace_id=trace_id,
                agent_id=agent_id,
                actor_sub=actor_sub,
                payload=payload,
            )
            entry_hash = audit_hash(prev_hash, entry)
            signature, key_version = self._signer.sign(entry_hash)  # raises -> rollback

            conn.execute(
                """INSERT INTO audit_log (seq, ts, event_type, trace_id, agent_id, actor_sub,
                                          payload, prev_hash, entry_hash, signature, key_version)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    seq,
                    ts,
                    event_type,
                    trace_id,
                    agent_id,
                    actor_sub,
                    Jsonb(payload),
                    prev_hash,
                    entry_hash,
                    signature,
                    key_version,
                ),
            )

        result = AuditEntry(seq, ts, event_type, entry_hash, prev_hash, signature, key_version)
        if self._checkpoint_path and seq % self._checkpoint_every == 0:
            self._write_checkpoint(result)
        if self._on_append is not None:
            self._on_append(event_type, payload)
        return result

    def _write_checkpoint(self, entry: AuditEntry) -> None:
        """Copy (seq, hash, signature) outside the database. In production this goes to
        WORM / object-lock storage, so even a DB superuser can't rewrite history unnoticed."""
        assert self._checkpoint_path is not None
        self._checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        line = {
            "seq": entry.seq,
            "ts": format_ts(entry.ts),
            "entry_hash": entry.entry_hash,
            "signature": entry.signature,
        }
        with self._checkpoint_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")
