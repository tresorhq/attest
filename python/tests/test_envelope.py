from __future__ import annotations

import pytest

from attest import (
    ENVELOPE_SCHEMA_V1,
    TRUST_BUNDLE_SCHEMA_V1,
    Envelope,
    EnvelopeMalformedError,
    SchemaMismatchError,
    TrustBundle,
)


def test_envelope_round_trips(envelope_dict: dict) -> None:
    env = Envelope.from_dict(envelope_dict)
    assert env.schema == ENVELOPE_SCHEMA_V1
    assert env.workload == "router"
    assert env.tls_spki_sha256 == "11" * 32
    assert env.workload_identity_tag == envelope_dict["workload_identity_tag"]
    assert env.workload_identity_manifest_jws == envelope_dict["workload_identity_manifest_jws"]
    assert env.max_age_seconds == 600


def test_envelope_lowercases_hex(envelope_dict: dict) -> None:
    envelope_dict["tls_spki_sha256"] = ("11" * 32).upper()
    env = Envelope.from_dict(envelope_dict)
    assert env.tls_spki_sha256 == "11" * 32


def test_envelope_rejects_wrong_schema(envelope_dict: dict) -> None:
    envelope_dict["schema"] = "tresor.attestation/v0"
    with pytest.raises(SchemaMismatchError):
        Envelope.from_dict(envelope_dict)


def test_envelope_rejects_missing_field(envelope_dict: dict) -> None:
    envelope_dict.pop("snp_report_b64")
    with pytest.raises(EnvelopeMalformedError):
        Envelope.from_dict(envelope_dict)


def test_trust_bundle_parses(bundle) -> None:  # type: ignore[no-untyped-def]
    tb = TrustBundle.from_dict(bundle.payload)
    assert tb.schema == TRUST_BUNDLE_SCHEMA_V1
    assert len(tb.allowed_workload_identity_tags) == 1
    assert len(tb.allowed_workload_identity_tags[0]) == 64
    assert len(tb.allowed_workload_identity_tags) == 1
    assert len(tb.allowed_workload_identity_tags[0]) == 64
    assert tb.min_tcb.boot_loader == 0


def test_trust_bundle_rejects_wrong_schema(bundle) -> None:  # type: ignore[no-untyped-def]
    payload = dict(bundle.payload)
    payload["schema"] = "garbage"
    with pytest.raises(SchemaMismatchError):
        TrustBundle.from_dict(payload)
