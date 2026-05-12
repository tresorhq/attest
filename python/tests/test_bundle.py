from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from attest import (
    BundleExpiredError,
    BundleMalformedError,
    BundleSignatureError,
    SchemaMismatchError,
)
from attest._bundle import sign_bundle, verify_bundle


def test_verify_bundle_happy(bundle) -> None:  # type: ignore[no-untyped-def]
    tb = verify_bundle(bundle.jws, bundle.release_root_pubkey)
    assert tb.workload == "router"


def test_verify_bundle_rejects_wrong_root(bundle) -> None:  # type: ignore[no-untyped-def]
    other_pub = ed25519.Ed25519PrivateKey.generate().public_key()
    with pytest.raises(BundleSignatureError):
        verify_bundle(bundle.jws, other_pub)


def test_verify_bundle_rejects_tampered_payload(bundle) -> None:  # type: ignore[no-untyped-def]
    parts = bundle.jws.split(".")
    parts[1] = parts[1][:-1] + ("A" if parts[1][-1] != "A" else "B")
    with pytest.raises(BundleSignatureError):
        verify_bundle(".".join(parts), bundle.release_root_pubkey)


def test_verify_bundle_rejects_bad_segment_count(bundle) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BundleMalformedError):
        verify_bundle("just.two", bundle.release_root_pubkey)


def test_verify_bundle_rejects_non_eddsa(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    payload = {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": "router",
        "issued_at": "2026-01-01T00:00:00Z",
        "valid_until": "2099-01-01T00:00:00Z",
        "allowed_hw_measurements": [],
        "allowed_workload_identity_tags": [],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": chain.root_pem,
    }
    # Manually craft a JWS with an unsupported alg.
    import base64 as b64
    import json

    header_b64 = (
        b64.urlsafe_b64encode(json.dumps({"alg": "RS256"}).encode()).rstrip(b"=").decode()
    )
    payload_b64 = (
        b64.urlsafe_b64encode(json.dumps(payload, sort_keys=True).encode())
        .rstrip(b"=")
        .decode()
    )
    sig_b64 = (
        b64.urlsafe_b64encode(priv.sign(f"{header_b64}.{payload_b64}".encode()))
        .rstrip(b"=")
        .decode()
    )
    with pytest.raises(BundleMalformedError):
        verify_bundle(f"{header_b64}.{payload_b64}.{sig_b64}", priv.public_key())


def test_verify_bundle_rejects_expired(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    past = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat().replace("+00:00", "Z")
    older = (datetime.now(timezone.utc) - timedelta(days=20)).isoformat().replace("+00:00", "Z")
    payload = {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": "router",
        "issued_at": older,
        "valid_until": past,
        "allowed_hw_measurements": [],
        "allowed_workload_identity_tags": [],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": chain.root_pem,
    }
    jws = sign_bundle(payload, priv)
    with pytest.raises(BundleExpiredError):
        verify_bundle(jws, priv.public_key())


def test_verify_bundle_rejects_wrong_schema(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    payload = {
        "schema": "tresor.trust-bundle/v0",
        "version": 1,
        "workload": "router",
        "issued_at": "2026-01-01T00:00:00Z",
        "valid_until": "2099-01-01T00:00:00Z",
        "allowed_hw_measurements": [],
        "allowed_workload_identity_tags": [],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": chain.root_pem,
    }
    jws = sign_bundle(payload, priv)
    with pytest.raises(SchemaMismatchError):
        verify_bundle(jws, priv.public_key())


# ── tresor_sigtransform JWS extension (spec §8b) ──────────────────────


def _craft_jws(header: dict, payload: dict, priv, *, prehash: bool) -> str:
    """Sign `payload` with a hand-crafted protected `header`.

    If `prehash` is True the bytes signed are SHA-256 of the standard
    JWS signing input — what the YubiKey-PIV signer in tresor-platform
    produces.
    """
    import base64 as b64
    import hashlib
    import json as _json

    header_b64 = (
        b64.urlsafe_b64encode(_json.dumps(header, separators=(",", ":")).encode())
        .rstrip(b"=")
        .decode()
    )
    payload_b64 = (
        b64.urlsafe_b64encode(_json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
        .rstrip(b"=")
        .decode()
    )
    signing_input = f"{header_b64}.{payload_b64}".encode()
    to_sign = hashlib.sha256(signing_input).digest() if prehash else signing_input
    sig_b64 = b64.urlsafe_b64encode(priv.sign(to_sign)).rstrip(b"=").decode()
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def _good_payload(chain) -> dict:  # type: ignore[no-untyped-def]
    return {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": "router",
        "issued_at": "2026-01-01T00:00:00Z",
        "valid_until": "2099-01-01T00:00:00Z",
        "allowed_hw_measurements": [],
        "allowed_workload_identity_tags": [],
        "min_tcb": {"boot_loader": 0, "snp": 0, "microcode": 0},
        "amd_root_ca_pem": chain.root_pem,
    }


def test_verify_bundle_accepts_sigtransform_sha256(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    jws = sign_bundle(_good_payload(chain), priv, sig_transform="sha256")
    tb = verify_bundle(jws, priv.public_key())
    assert tb.workload == "router"


def test_verify_bundle_rejects_sigtransform_without_crit(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    header = {"alg": "EdDSA", "typ": "JWT", "tresor_sigtransform": "sha256"}
    jws = _craft_jws(header, _good_payload(chain), priv, prehash=True)
    with pytest.raises(BundleMalformedError):
        verify_bundle(jws, priv.public_key())


def test_verify_bundle_rejects_unknown_crit_param(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    header = {"alg": "EdDSA", "typ": "JWT", "crit": ["x-unknown"], "x-unknown": 1}
    jws = _craft_jws(header, _good_payload(chain), priv, prehash=False)
    with pytest.raises(BundleMalformedError):
        verify_bundle(jws, priv.public_key())


def test_verify_bundle_rejects_crit_naming_missing_header(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    header = {"alg": "EdDSA", "typ": "JWT", "crit": ["tresor_sigtransform"]}
    jws = _craft_jws(header, _good_payload(chain), priv, prehash=False)
    with pytest.raises(BundleMalformedError):
        verify_bundle(jws, priv.public_key())


def test_verify_bundle_rejects_unknown_sigtransform_value(chain) -> None:  # type: ignore[no-untyped-def]
    priv = ed25519.Ed25519PrivateKey.generate()
    header = {
        "alg": "EdDSA",
        "typ": "JWT",
        "crit": ["tresor_sigtransform"],
        "tresor_sigtransform": "sha512",
    }
    jws = _craft_jws(header, _good_payload(chain), priv, prehash=False)
    with pytest.raises(BundleMalformedError):
        verify_bundle(jws, priv.public_key())
