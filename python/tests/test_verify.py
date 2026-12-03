from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone

import pytest

from attest import (
    AMDRootMissingError,
    Envelope,
    IdentityTagNotAllowedError,
    MeasurementNotAllowedError,
    ReportDataMismatchError,
    SPKIMismatchError,
    TCBBelowFloorError,
    VCEKChainInvalidError,
    WorkloadManifestMismatchError,
    WorkloadManifestSignatureInvalidError,
    WorkloadManifestTagMismatchError,
    verify,
)
from tests.conftest import SPKI_HEX, build_bundle, build_manifest, build_snp_report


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
    assert tup.workload_identity_tag == env.workload_identity_tag
    assert tup.bundle_version == 1
    assert tup.workload_manifest.workload == "router"
    assert tup.workload_manifest.version == "v1.42.3"


def test_verify_rejects_spki_mismatch(envelope_dict, bundle) -> None:  # type: ignore[no-untyped-def]
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(SPKIMismatchError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=b"\x00" * 32,
        )


def test_verify_rejects_measurement_not_allowlisted(
    chain, envelope_dict, manifest, release_root_priv
) -> None:  # type: ignore[no-untyped-def]
    bundle = build_bundle(
        chain,
        measurement_hex="cd" * 48,
        tag_hex=manifest.tag_hex,
        release_root_priv=release_root_priv,
    )
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(MeasurementNotAllowedError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_identity_tag_not_allowlisted(
    chain, envelope_dict, release_root_priv
) -> None:  # type: ignore[no-untyped-def]
    bundle = build_bundle(chain, tag_hex="ee" * 32, release_root_priv=release_root_priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(IdentityTagNotAllowedError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_tcb_below_floor(chain, envelope_dict, manifest, release_root_priv) -> None:  # type: ignore[no-untyped-def]
    bundle = build_bundle(
        chain,
        snp_min=99,
        tag_hex=manifest.tag_hex,
        release_root_priv=release_root_priv,
    )  # default report has snp_tcb=5
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(TCBBelowFloorError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_report_data_mismatch(chain, bundle, manifest) -> None:  # type: ignore[no-untyped-def]
    # Report bound to the WRONG spki.
    bad_report = build_snp_report(chain, spki_hex="ff" * 32, tag_hex=manifest.tag_hex)
    envelope_dict = {
        "schema": "tresor.attestation/v1",
        "workload": "router",
        "snp_report_b64": base64.b64encode(bad_report.raw).decode(),
        "vcek_chain_pem": chain.chain_pem,
        "tls_spki_sha256": SPKI_HEX,  # but envelope still claims the original
        "workload_identity_tag": manifest.tag_hex,
        "workload_identity_manifest_jws": manifest.jws,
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


def test_verify_rejects_chain_with_wrong_root(
    chain, envelope_dict, manifest, release_root_priv
) -> None:  # type: ignore[no-untyped-def]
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
    # Build a bundle pinning the wrong root, signed under the *same*
    # release-root key the manifest in envelope_dict is bound to.
    from attest._bundle import sign_bundle

    payload = {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": "router",
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "valid_until": (now + timedelta(days=30)).isoformat().replace("+00:00", "Z"),
        "allowed_hw_measurements": ["ab" * 48],
        "allowed_workload_identity_tags": [manifest.tag_hex],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": other_root_pem,
    }
    jws = sign_bundle(payload, release_root_priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(VCEKChainInvalidError):
        verify(
            envelope=env,
            bundle_jws=jws,
            release_root_pubkey=release_root_priv.public_key(),
            live_tls_spki=_spki(),
        )


def test_verify_rejects_missing_amd_root(chain, envelope_dict, manifest, release_root_priv) -> None:  # type: ignore[no-untyped-def]
    from attest._bundle import sign_bundle

    now = datetime.now(timezone.utc)
    payload = {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": "router",
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "valid_until": (now + timedelta(days=30)).isoformat().replace("+00:00", "Z"),
        "allowed_hw_measurements": ["ab" * 48],
        "allowed_workload_identity_tags": [manifest.tag_hex],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": "",
    }
    jws = sign_bundle(payload, release_root_priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(AMDRootMissingError):
        verify(
            envelope=env,
            bundle_jws=jws,
            release_root_pubkey=release_root_priv.public_key(),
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


def test_verify_rejects_workload_manifest_signature_invalid(
    chain, envelope_dict, release_root_priv
) -> None:  # type: ignore[no-untyped-def]
    # Sign a manifest under an unrelated key but make tag/REPORT_DATA/bundle
    # consistent so only the signature check fails.
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed

    bogus_priv = _ed.Ed25519PrivateKey.generate()
    bogus = build_manifest(bogus_priv)
    bad_report = build_snp_report(chain, tag_hex=bogus.tag_hex)
    envelope_dict["snp_report_b64"] = base64.b64encode(bad_report.raw).decode()
    envelope_dict["workload_identity_tag"] = bogus.tag_hex
    envelope_dict["workload_identity_manifest_jws"] = bogus.jws
    bundle = build_bundle(chain, tag_hex=bogus.tag_hex, release_root_priv=release_root_priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(WorkloadManifestSignatureInvalidError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_workload_manifest_tag_mismatch(
    chain, envelope_dict, manifest, release_root_priv
) -> None:  # type: ignore[no-untyped-def]
    # Lie about the tag (envelope tag and bundle allowlist agree, but
    # SHA-256(jws) != tag).
    import hashlib as _h

    bogus_tag = _h.sha256(b"not the real jws").hexdigest()
    bad_report = build_snp_report(chain, tag_hex=bogus_tag)
    envelope_dict["snp_report_b64"] = base64.b64encode(bad_report.raw).decode()
    envelope_dict["workload_identity_tag"] = bogus_tag
    bundle = build_bundle(chain, tag_hex=bogus_tag, release_root_priv=release_root_priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(WorkloadManifestTagMismatchError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_rejects_workload_manifest_role_mismatch(
    chain, envelope_dict, release_root_priv
) -> None:  # type: ignore[no-untyped-def]
    # Manifest claims workload="orchestrator" but envelope says "router".
    other = build_manifest(release_root_priv, workload="orchestrator")
    bad_report = build_snp_report(chain, tag_hex=other.tag_hex)
    envelope_dict["snp_report_b64"] = base64.b64encode(bad_report.raw).decode()
    envelope_dict["workload_identity_tag"] = other.tag_hex
    envelope_dict["workload_identity_manifest_jws"] = other.jws
    bundle = build_bundle(chain, tag_hex=other.tag_hex, release_root_priv=release_root_priv)
    env = Envelope.from_dict(envelope_dict)
    with pytest.raises(WorkloadManifestMismatchError):
        verify(
            envelope=env,
            bundle_jws=bundle.jws,
            release_root_pubkey=bundle.release_root_pubkey,
            live_tls_spki=_spki(),
        )


def test_verify_accepts_chain_with_multiple_roots(
    chain, envelope_dict, manifest, release_root_priv
) -> None:  # type: ignore[no-untyped-def]
    """Trust bundle's amd_root_ca_pem may concatenate several self-signed
    AMD roots (Milan ARK + Genoa ARK + Turin ARK during a fleet
    migration). Verification must succeed when the chain is rooted at
    *any one* of them.
    """
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from attest._bundle import sign_bundle

    # Stand-in for a different CPU generation's ARK (e.g. Genoa).
    other_key = ec.generate_private_key(ec.SECP384R1())
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Other Gen ARK")])
    now = datetime.now(timezone.utc)
    other_root = (
        x509.CertificateBuilder()
        .subject_name(other_name)
        .issuer_name(other_name)
        .public_key(other_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(other_key, hashes.SHA384())
    )
    other_pem = other_root.public_bytes(serialization.Encoding.PEM).decode()

    iso_now = now.isoformat().replace("+00:00", "Z")
    iso_far = (now + timedelta(days=30)).isoformat().replace("+00:00", "Z")

    for label, multi_pem in (
        ("real_then_other", chain.root_pem + other_pem),
        ("other_then_real", other_pem + chain.root_pem),
    ):
        payload = {
            "schema": "tresor.trust-bundle/v1",
            "version": 1,
            "workload": "router",
            "issued_at": iso_now,
            "valid_until": iso_far,
            "allowed_hw_measurements": ["ab" * 48],
            "allowed_workload_identity_tags": [manifest.tag_hex],
            "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
            "amd_root_ca_pem": multi_pem,
        }
        jws = sign_bundle(payload, release_root_priv)
        env = Envelope.from_dict(envelope_dict)
        tup = verify(
            envelope=env,
            bundle_jws=jws,
            release_root_pubkey=release_root_priv.public_key(),
            live_tls_spki=_spki(),
        )
        assert tup.measurement == "ab" * 48, f"{label}: unexpected measurement"
