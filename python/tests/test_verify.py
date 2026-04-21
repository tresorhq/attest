from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from tests.conftest import SPKI_HEX, TAG_HEX, build_bundle, build_snp_report
from tresor_attest import (
    AMDRootMissingError,
    Envelope,
    IdentityTagNotAllowedError,
    MeasurementNotAllowedError,
    ReportDataMismatchError,
    SPKIMismatchError,
    TCBBelowFloorError,
    VCEKChainInvalidError,
    verify,
)


def _spki() -> bytes:
    return bytes.fromhex(SPKI_HEX)


def test_verify_happy_path(envelope_dict, bundle) -> None:  # type: ignore[no-untyped-def]
    env = Envelope.from_dict(envelope_dict)
    tup = verify(
        envelope=env,
        bundle_jws=bundle.jws,
        release_root_pubkey=bundle.release_root_pubkey,
        live_tls_spki=_spki(),
    )
    assert tup.measurement == "ab" * 48
    assert tup.workload_identity_tag == "22" * 32
    assert tup.bundle_version == 1


def test_verify_rejects_spki_mismatch(envelope_dict, bundle) -> None:  # type: ignore[no-untyped-def]
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(SPKIMismatchError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=b"\x00" * 32,
        )


def test_verify_rejects_measurement_not_allowlisted(chain, envelope_dict) -> None:  # type: ignore[no-untyped-def]
    bundle = build_bundle(chain, measurement_hex="cd" * 48)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(MeasurementNotAllowedError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_identity_tag_not_allowlisted(chain, envelope_dict) -> None:  # type: ignore[no-untyped-def]
    bundle = build_bundle(chain, tag_hex="ee" * 32)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(IdentityTagNotAllowedError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_tcb_below_floor(chain, envelope_dict) -> None:  # type: ignore[no-untyped-def]
    bundle = build_bundle(chain, snp_min=99)  # default report has snp_tcb=5
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(TCBBelowFloorError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_report_data_mismatch(chain, bundle) -> None:  # type: ignore[no-untyped-def]
    # Report bound to the WRONG spki.
    bad_report = build_snp_report(chain, spki_hex="ff" * 32)
    envelope_dict = {
        "schema": "tresor.attestation/v1",
        "workload": "router",
        "snp_report_b64": base64.b64encode(bad_report.raw).decode(),
        "vcek_chain_pem": chain.chain_pem,
        "tls_spki_sha256": SPKI_HEX,  # but envelope still claims the original
        "workload_identity_tag": TAG_HEX,
        "trust_bundle_url": "https://t.example/api/router.json",
        "issued_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "max_age_seconds": 600,
    }
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(ReportDataMismatchError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_chain_with_wrong_root(chain, envelope_dict) -> None:  # type: ignore[no-untyped-def]
    # Bundle has a different self-signed root than the one that issued the chain.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    other_root_key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other Root")])
    now = datetime.now(timezone.utc)
    other_root = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(other_root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(other_root_key, hashes.SHA384())
    )
    other_root_pem = other_root.public_bytes(serialization.Encoding.PEM).decode()
    # Build a bundle pinning the wrong root.
    priv = ed25519.Ed25519PrivateKey.generate()
    from tresor_attest._bundle import sign_bundle

    payload = {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": "router",
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "valid_until": (now + timedelta(days=30)).isoformat().replace("+00:00", "Z"),
        "allowed_hw_measurements": ["ab" * 48],
        "allowed_workload_identity_tags": [TAG_HEX],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": other_root_pem,
    }
    jws = sign_bundle(payload, priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(VCEKChainInvalidError):
        verify(
            envelope=env,
            bundle_jws=jws,
            release_root_pubkey=priv.public_key(),
            live_tls_spki=_spki(),
        )


def test_verify_rejects_missing_amd_root(chain, envelope_dict) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    from tresor_attest._bundle import sign_bundle

    now = datetime.now(timezone.utc)
    payload = {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": "router",
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "valid_until": (now + timedelta(days=30)).isoformat().replace("+00:00", "Z"),
        "allowed_hw_measurements": ["ab" * 48],
        "allowed_workload_identity_tags": [TAG_HEX],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": "",
    }
    jws = sign_bundle(payload, priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(AMDRootMissingError):
        verify(
            envelope=env,
            bundle_jws=jws,
            release_root_pubkey=priv.public_key(),
            live_tls_spki=_spki(),
        )


def test_verify_skip_chain_still_runs_other_steps(envelope_dict, bundle) -> None:  # type: ignore[no-untyped-def]
    env = Envelope.from_dict(envelope_dict)
    tup = verify(
        envelope=env,
        bundle_jws=bundle.jws,
        release_root_pubkey=bundle.release_root_pubkey,
        live_tls_spki=_spki(),
        skip_chain_verify=True,
    )
    assert tup.measurement == "ab" * 48
