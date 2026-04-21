from __future__ import annotations

import pytest

from tresor_attest import SNPParseError, SNPReportSignatureError
from tresor_attest._snp import (
    measurement,
    report_data,
    reported_tcb,
    verify_report_signature,
)


def test_extract_fields(snp_report) -> None:  # type: ignore[no-untyped-def]
    raw = snp_report.raw
    assert measurement(raw) == "ab" * 48
    rd = report_data(raw)
    assert len(rd) == 64
    assert rd[:32] == snp_report.report_data_b32
    tcb = reported_tcb(raw)
    assert tcb.boot_loader == 1
    assert tcb.snp == 5
    assert tcb.microcode == 100


def test_extract_truncated_raises() -> None:
    with pytest.raises(SNPParseError):
        measurement(b"\x00" * 0x10)


def test_signature_verifies_against_leaf(snp_report, chain) -> None:  # type: ignore[no-untyped-def]
    verify_report_signature(snp_report.raw, chain.leaf_cert)


def test_signature_rejects_tampered_body(snp_report, chain) -> None:  # type: ignore[no-untyped-def]
    tampered = bytearray(snp_report.raw)
    tampered[0x90] ^= 0x01  # flip a bit in MEASUREMENT
    with pytest.raises(SNPReportSignatureError):
        verify_report_signature(bytes(tampered), chain.leaf_cert)


def test_signature_rejects_wrong_key(snp_report, chain) -> None:  # type: ignore[no-untyped-def]
    # Verifying with the root key (different ECDSA keypair) must fail.
    other_cert = chain.root_cert
    with pytest.raises(SNPReportSignatureError):
        verify_report_signature(snp_report.raw, other_cert)
