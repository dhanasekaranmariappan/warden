"""M1 acceptance checks for the audit log (docs/BUILD_PLAN.md, M1)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
import pytest
from warden_core.audit import (
    AuditWriter,
    LocalEd25519Signer,
    OpenBaoTransitSigner,
    SigningError,
    verify_chain,
)

from .conftest import PgDatabase

pytestmark = pytest.mark.integration

SIGNER = LocalEd25519Signer()


def _count(dsn: str) -> int:
    with psycopg.connect(dsn) as conn:
        row = conn.execute("SELECT count(*) FROM audit_log").fetchone()
        assert row is not None
        return int(row[0])


def _tamper(admin_dsn: str, sql: str, params: tuple[object, ...] = ()) -> None:
    """Simulate a DBA who bypasses the triggers (session_replication_role=replica)."""
    with psycopg.connect(admin_dsn) as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute(sql, params)  # type: ignore[arg-type]


def test_1000_appends_then_verify_ok(db: PgDatabase) -> None:
    w = AuditWriter(db.app_dsn, SIGNER)
    for i in range(1000):
        w.append("POLICY_DECISION", {"i": i, "effect": "allow"}, trace_id=f"t{i}")
    result = verify_chain(db.app_dsn, SIGNER)
    assert result.ok, str(result)
    assert result.checked == 1000


def test_tricky_payloads_round_trip(db: PgDatabase) -> None:
    w = AuditWriter(db.app_dsn, SIGNER)
    w.append("ACTION_PROPOSED", {"name": "Jürgen ✓ தமிழ்", "f": 1.5, "big": 2**53 - 1, "n": None})
    w.append("ACTION_PROPOSED", {"nested": {"z": [1, {"b": 2, "a": 1}], "a": "x"}, "ok": True})
    assert verify_chain(db.app_dsn, SIGNER).ok


def test_unsafe_integers_are_rejected_and_nothing_is_written(db: PgDatabase) -> None:
    # RFC 8785 only allows integers JavaScript can represent exactly (|n| <= 2**53 - 1).
    with pytest.raises(ValueError):
        AuditWriter(db.app_dsn, SIGNER).append("MODEL_CALL", {"tokens": 2**53})
    assert _count(db.app_dsn) == 0


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_log SET payload = '{}'::jsonb",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ],
)
def test_app_role_cannot_change_history(db: PgDatabase, sql: str) -> None:
    AuditWriter(db.app_dsn, SIGNER).append("POLICY_DECISION", {"x": 1})
    with psycopg.connect(db.app_dsn) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(sql)


def test_trigger_blocks_even_the_owner(db: PgDatabase) -> None:
    AuditWriter(db.app_dsn, SIGNER).append("POLICY_DECISION", {"x": 1})
    with psycopg.connect(db.admin_dsn) as conn, pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("UPDATE audit_log SET actor_sub = 'mallory'")


def test_superuser_edit_is_found_at_the_exact_seq(db: PgDatabase) -> None:
    w = AuditWriter(db.app_dsn, SIGNER)
    for i in range(60):
        w.append("POLICY_DECISION", {"i": i, "effect": "deny"})
    _tamper(
        db.admin_dsn,
        """UPDATE audit_log SET payload = '{"i": 36, "effect": "allow"}'
                             WHERE seq = 37""",
    )
    result = verify_chain(db.app_dsn, SIGNER)
    assert not result.ok
    assert result.first_broken_seq == 37
    assert "hash mismatch" in result.reason


def test_superuser_delete_is_found(db: PgDatabase) -> None:
    w = AuditWriter(db.app_dsn, SIGNER)
    for i in range(20):
        w.append("POLICY_DECISION", {"i": i})
    _tamper(db.admin_dsn, "DELETE FROM audit_log WHERE seq = 12")
    result = verify_chain(db.app_dsn, SIGNER)
    assert (result.ok, result.first_broken_seq) == (False, 12)
    assert "missing" in result.reason


def test_forged_signature_is_found(db: PgDatabase) -> None:
    w = AuditWriter(db.app_dsn, SIGNER)
    for i in range(5):
        w.append("POLICY_DECISION", {"i": i})
    other_key = LocalEd25519Signer()
    sig, _ = other_key.sign("anything")
    _tamper(db.admin_dsn, "UPDATE audit_log SET signature = %s WHERE seq = 3", (sig,))
    result = verify_chain(db.app_dsn, SIGNER)
    assert (result.ok, result.first_broken_seq) == (False, 3)


def test_50_concurrent_appends_make_one_chain(db: PgDatabase) -> None:
    w = AuditWriter(db.app_dsn, SIGNER)
    with ThreadPoolExecutor(max_workers=10) as pool:
        entries = list(pool.map(lambda i: w.append("MODEL_CALL", {"i": i}), range(50)))
    assert sorted(e.seq for e in entries) == list(range(1, 51))
    assert len({e.prev_hash for e in entries}) == 50  # no two entries share a parent: no fork
    assert verify_chain(db.app_dsn, SIGNER).ok


class _BrokenSigner(LocalEd25519Signer):
    def sign(self, message: str) -> tuple[str, int]:
        raise SigningError("OpenBao unreachable")


def test_signer_down_means_nothing_is_written(db: PgDatabase) -> None:
    AuditWriter(db.app_dsn, SIGNER).append("POLICY_DECISION", {"before": True})
    with pytest.raises(SigningError):
        AuditWriter(db.app_dsn, _BrokenSigner()).append("POLICY_DECISION", {"lost": True})
    unreachable = OpenBaoTransitSigner("http://127.0.0.1:9", "t", "audit-signing", timeout=0.5)
    with pytest.raises(SigningError):
        AuditWriter(db.app_dsn, unreachable).append("POLICY_DECISION", {"lost": True})
    assert _count(db.app_dsn) == 1


def test_checkpoints_catch_a_truncated_tail(db: PgDatabase, tmp_path: Path) -> None:
    cp = tmp_path / "checkpoints.jsonl"
    w = AuditWriter(db.app_dsn, SIGNER, checkpoint_every=25, checkpoint_path=cp)
    for i in range(100):
        w.append("POLICY_DECISION", {"i": i})
    assert len(cp.read_text().splitlines()) == 4
    assert verify_chain(db.app_dsn, SIGNER, cp).ok
    # Deleting the newest rows leaves a chain that is internally consistent...
    _tamper(db.admin_dsn, "DELETE FROM audit_log WHERE seq > 90")
    assert verify_chain(db.app_dsn, SIGNER).ok
    # ...but the checkpoint stored outside the database exposes it.
    result = verify_chain(db.app_dsn, SIGNER, cp)
    assert not result.ok and "ends early" in result.reason
