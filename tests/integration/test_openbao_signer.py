"""Signing through a real OpenBao transit key. Needs WARDEN_TEST_OPENBAO_ADDR."""

import os

import pytest
from warden_core.audit import OpenBaoTransitSigner

pytestmark = pytest.mark.integration

ADDR = os.environ.get("WARDEN_TEST_OPENBAO_ADDR")
TOKEN = os.environ.get("OPENBAO_DEV_ROOT_TOKEN", "dev-root-token")


@pytest.fixture
def signer() -> OpenBaoTransitSigner:
    if not ADDR:
        pytest.skip("WARDEN_TEST_OPENBAO_ADDR not set")
    return OpenBaoTransitSigner(ADDR, TOKEN, "audit-signing")


def test_sign_and_verify(signer: OpenBaoTransitSigner) -> None:
    sig, version = signer.sign("a" * 64)
    assert sig.startswith("vault:v") and version >= 1
    assert signer.verify("a" * 64, sig)


def test_signature_does_not_verify_for_other_content(signer: OpenBaoTransitSigner) -> None:
    sig, _ = signer.sign("a" * 64)
    assert not signer.verify("b" * 64, sig)
