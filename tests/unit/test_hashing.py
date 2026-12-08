from warden_common.hashing import (
    GENESIS_HASH,
    audit_hash,
    canonical_bytes,
    params_sha256,
    verify_chain,
)


def test_canonical_bytes_ignore_key_order_and_whitespace() -> None:
    assert canonical_bytes({"b": 1, "a": [1, 2]}) == canonical_bytes({"a": [1, 2], "b": 1})


def test_params_hash_changes_when_any_param_changes() -> None:
    a = params_sha256({"to": ["partner@example.org"], "subject": "Q3"})
    b = params_sha256({"to": ["attacker@evil.test"], "subject": "Q3"})
    assert a != b
    assert len(a) == 64


def _build_chain(n: int) -> list[dict]:
    chain, prev = [], GENESIS_HASH
    for i in range(n):
        canonical = {"seq": i + 1, "event_type": "POLICY_DECISION", "payload": {"n": i}}
        h = audit_hash(prev, canonical)
        chain.append({"prev_hash": prev, "entry_hash": h, "canonical": canonical})
        prev = h
    return chain


def test_intact_chain_verifies() -> None:
    assert verify_chain(_build_chain(1000)) is None


def test_tampered_entry_is_detected_at_the_exact_position() -> None:
    chain = _build_chain(50)
    chain[17]["canonical"]["payload"]["n"] = 999  # someone edits a row
    assert verify_chain(chain) == 17


def test_removed_entry_breaks_the_chain() -> None:
    chain = _build_chain(10)
    del chain[4]
    assert verify_chain(chain) == 4
