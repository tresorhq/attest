"""Tests for the v1.az-snp-vtpm verifier (Python port of `attest/go.VerifyAzVTPM`).

Builds fully synthetic HCL reports + runtime_data + TPM2 quotes so the
verifier code paths run end-to-end without any vendor evidence.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import struct
from dataclasses import dataclass
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import attest._az_vtpm as az_vtpm_module
from attest import (
    AKBindingMismatchError,
    EnvelopeAzVTPM,
    HCLReportMalformedError,
    RuntimeDataMalformedError,
    TPMQuoteMalformedError,
    TPMQuotePCRDigestMismatchError,
    TPMQuotePCRPolicyMismatchError,
    TPMQuoteQualifyingDataMismatchError,
    TPMQuoteSignatureInvalidError,
    verify_az_vtpm,
    verify_envelope_json,
)
from attest._az_vtpm import (
    extract_ak_from_runtime_data,
    parse_tpms_attest,
    split_hcl_report,
)
from attest._bundle import sign_bundle
from attest._snp import encode_report_signature
from tests.conftest import (
    AZ_PCR_POLICY,
    MEASUREMENT_HEX,
    SPKI_HEX,
    TRUST_BUNDLE_URL,
    WORKLOAD,
    SyntheticBundle,
    SyntheticChain,
    SyntheticManifest,
    build_bundle,
    build_manifest,
)

# ── Synthetic builders ──────────────────────────────────────────────────


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def build_snp_body_with_rd32(
    chain: SyntheticChain,
    rd32: bytes,
    *,
    measurement_hex: str = MEASUREMENT_HEX,
    boot_loader: int = 1,
    snp_tcb: int = 5,
    microcode: int = 100,
) -> bytes:
    """SNP report bound to ``rd32`` in ``REPORT_DATA[0:32]``."""
    body = bytearray(0x2A0)
    body[0x90 : 0x90 + 48] = bytes.fromhex(measurement_hex)
    rd_full = bytearray(64)
    rd_full[:32] = rd32
    body[0x50 : 0x50 + 64] = bytes(rd_full)
    body[0x180] = boot_loader
    body[0x181] = 0
    body[0x186] = snp_tcb
    body[0x187] = microcode
    sig = chain.leaf_key.sign(bytes(body), ec.ECDSA(hashes.SHA384()))
    r_int, s_int = decode_dss_signature(sig)
    return encode_report_signature(bytes(body), r_int, s_int)


def build_runtime_data(ak_pub: rsa.RSAPublicKey) -> bytes:
    nums = ak_pub.public_numbers()
    n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e_bytes = nums.e.to_bytes(max(1, (nums.e.bit_length() + 7) // 8), "big")
    doc = {
        "keys": [
            {"kty": "RSA", "kid": "HCLAkPub", "e": _b64u(e_bytes), "n": _b64u(n_bytes)}
        ]
    }
    return json.dumps(doc, separators=(",", ":")).encode("utf-8")


def build_hcl_report(snp_report: bytes, runtime_data: bytes) -> bytes:
    """Pack a minimal Azure HCL report.

    Layout: outer header (32) + SNP (1184) + outer VarHeader (12) +
    inner TLV header (8) + runtime_data.
    """
    inner_tlv_size = 8 + len(runtime_data)
    out = bytearray(32 + 1184 + 12 + inner_tlv_size)
    out[0:4] = b"HCLA"
    struct.pack_into("<I", out, 4, 1)  # version
    struct.pack_into("<I", out, 8, len(out))  # report_size
    struct.pack_into("<I", out, 12, 2)  # report_type = SNP
    out[32 : 32 + 1184] = snp_report
    var_off = 32 + 1184
    # Outer VarHeader: data_size=inner_tlv_size, version=1, type=2.
    struct.pack_into("<I", out, var_off + 0, inner_tlv_size)
    struct.pack_into("<I", out, var_off + 4, 1)
    struct.pack_into("<I", out, var_off + 8, 2)
    # Inner TLV: entry_type=1, entry_size=len(runtime_data).
    inner_off = var_off + 12
    struct.pack_into("<I", out, inner_off + 0, 1)
    struct.pack_into("<I", out, inner_off + 4, len(runtime_data))
    out[inner_off + 8 :] = runtime_data
    return bytes(out)


def _be(fmt: str, *vals: int) -> bytes:
    return struct.pack(">" + fmt, *vals)


def _tpm2b(b: bytes) -> bytes:
    return _be("H", len(b)) + b


def build_tpms_attest(extra_data: bytes, pcr_digest: bytes) -> bytes:
    """Encode a minimal TPMS_ATTEST(quote)."""
    parts = [
        _be("I", 0xFF544347),     # magic
        _be("H", 0x8018),         # type = TPM_ST_ATTEST_QUOTE
        _tpm2b(b""),              # qualifiedSigner
        _tpm2b(extra_data),       # extraData
        b"\x00" * 17,             # clockInfo
        _be("Q", 0),              # firmwareVersion
        # TPML_PCR_SELECTION: count=1, [hash=SHA256(0x000B), sizeOfSelect=3, mask=07 00 00]
        _be("I", 1),
        _be("H", 0x000B),
        _be("B", 3),
        b"\x07\x00\x00",
        _tpm2b(pcr_digest),
    ]
    return b"".join(parts)


@dataclass
class AzFixture:
    envelope_dict: dict
    bundle: SyntheticBundle
    spki_bytes: bytes


def build_az_fixture(
    chain: SyntheticChain,
    manifest: SyntheticManifest,
    bundle: SyntheticBundle,
) -> AzFixture:
    spki_bytes = bytes.fromhex(SPKI_HEX)
    tag_bytes = bytes.fromhex(manifest.tag_hex)

    ak_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ak_pub = ak_priv.public_key()
    runtime_data = build_runtime_data(ak_pub)
    rd32 = hashlib.sha256(runtime_data).digest()
    snp_report = build_snp_body_with_rd32(chain, rd32)
    hcl = build_hcl_report(snp_report, runtime_data)

    pcrs = [bytes([i]) * 32 for i in range(3)]
    pcr_digest = hashlib.sha256(b"".join(pcrs)).digest()
    extra_data = hashlib.sha256(spki_bytes + tag_bytes).digest()
    quote_msg = build_tpms_attest(extra_data, pcr_digest)
    sig = ak_priv.sign(quote_msg, padding.PKCS1v15(), hashes.SHA256())

    ak_pub_der = ak_pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    envelope = {
        "schema": "tresor.attestation/v1.az-snp-vtpm",
        "workload": WORKLOAD,
        "hcl_report_b64": base64.b64encode(hcl).decode("ascii"),
        "tpm_quote": {
            "message_b64": base64.b64encode(quote_msg).decode("ascii"),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "pcrs_sha256_hex": [p.hex() for p in pcrs],
        },
        "ak_pub_b64": base64.b64encode(ak_pub_der).decode("ascii"),
        "vcek_chain_pem": chain.chain_pem,
        "tls_spki_sha256": SPKI_HEX,
        "workload_identity_tag": manifest.tag_hex,
        "workload_identity_manifest_jws": manifest.jws,
        "trust_bundle_url": TRUST_BUNDLE_URL,
        "issued_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "max_age_seconds": 600,
    }
    return AzFixture(envelope_dict=envelope, bundle=bundle, spki_bytes=spki_bytes)


@pytest.fixture
def az(
    chain: SyntheticChain,
    manifest: SyntheticManifest,
    bundle: SyntheticBundle,
) -> AzFixture:
    return build_az_fixture(chain, manifest, bundle)


# ── Happy path ─────────────────────────────────────────────────────────


def test_verify_az_vtpm_happy_path(az: AzFixture) -> None:
    env = EnvelopeAzVTPM.from_dict(az.envelope_dict)
    out = verify_az_vtpm(
        env,
        az.bundle.jws,
        az.bundle.release_root_pubkey,
        az.spki_bytes,
    )
    assert out.tls_spki_sha256 == SPKI_HEX
    assert out.measurement == MEASUREMENT_HEX
    assert out.workload_identity_tag == env.workload_identity_tag


def test_verify_envelope_json_dispatcher(az: AzFixture) -> None:
    out = verify_envelope_json(
        az.envelope_dict,
        az.bundle.jws,
        az.bundle.release_root_pubkey,
        az.spki_bytes,
    )
    assert out.measurement == MEASUREMENT_HEX


def test_verify_az_vtpm_accepts_delegated_manifest_key(
    chain: SyntheticChain,
    release_root_priv: ed25519.Ed25519PrivateKey,
) -> None:
    delegate_priv = ed25519.Ed25519PrivateKey.generate()
    manifest = build_manifest(delegate_priv)
    base_bundle = build_bundle(
        chain,
        tag_hex=manifest.tag_hex,
        release_root_priv=release_root_priv,
    )
    delegate_pubkey = delegate_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    payload = dict(base_bundle.payload)
    payload["delegated_keys"] = {
        "workload_manifest": {
            "kid": "wm-1",
            "alg": "EdDSA",
            "raw_pubkey_hex": delegate_pubkey.hex(),
        }
    }
    bundle = SyntheticBundle(
        jws=sign_bundle(payload, release_root_priv),
        payload=payload,
        release_root_pubkey=base_bundle.release_root_pubkey,
        release_root_privkey=base_bundle.release_root_privkey,
    )
    az = build_az_fixture(chain, manifest, bundle)
    env = EnvelopeAzVTPM.from_dict(az.envelope_dict)

    out = verify_az_vtpm(
        env,
        bundle.jws,
        bundle.release_root_pubkey,
        az.spki_bytes,
    )

    assert out.workload_manifest.version == manifest.payload["version"]


@pytest.mark.parametrize(
    "policy",
    [
        None,  # bundle approves no PCR values at all
        {**AZ_PCR_POLICY, "2": ["ff" * 32]},  # a quoted value is not approved
        {k: v for k, v in AZ_PCR_POLICY.items() if k != "2"},  # a quoted PCR is unpinned
        {**AZ_PCR_POLICY, "7": ["07" * 32]},  # a pinned PCR is not in the quote
    ],
)
def test_verify_az_vtpm_rejects_unapproved_pcrs(
    chain: SyntheticChain,
    manifest: SyntheticManifest,
    release_root_priv: ed25519.Ed25519PrivateKey,
    policy: dict[str, list[str]] | None,
) -> None:
    bundle = build_bundle(
        chain,
        tag_hex=manifest.tag_hex,
        release_root_priv=release_root_priv,
        allowed_vtpm_pcrs=policy,
    )
    az = build_az_fixture(chain, manifest, bundle)
    with pytest.raises(TPMQuotePCRPolicyMismatchError):
        verify_az_vtpm(
            EnvelopeAzVTPM.from_dict(az.envelope_dict),
            bundle.jws,
            bundle.release_root_pubkey,
            az.spki_bytes,
        )


def test_verify_az_vtpm_rejects_selected_pcr_missing_from_envelope(
    az: AzFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The quote selects a fourth PCR that neither the envelope nor the policy carries.
    real = az_vtpm_module.parse_tpms_attest

    def with_extra_selection(buf: bytes):  # type: ignore[no-untyped-def]
        return dataclasses.replace(real(buf), pcr_indices=(0, 1, 2, 7))

    monkeypatch.setattr(az_vtpm_module, "parse_tpms_attest", with_extra_selection)
    with pytest.raises(TPMQuotePCRPolicyMismatchError):
        verify_az_vtpm(
            EnvelopeAzVTPM.from_dict(az.envelope_dict),
            az.bundle.jws,
            az.bundle.release_root_pubkey,
            az.spki_bytes,
        )


# ── Unit tests for parsers ─────────────────────────────────────────────


def test_split_hcl_bad_magic() -> None:
    with pytest.raises(HCLReportMalformedError, match="magic"):
        split_hcl_report(b"XXXX" + b"\x00" * (32 + 1184 + 12 + 8))


def test_split_hcl_bad_report_type() -> None:
    buf = bytearray(b"HCLA" + b"\x00" * (32 - 4 + 1184 + 12 + 8))
    struct.pack_into("<I", buf, 12, 7)  # not SNP
    with pytest.raises(HCLReportMalformedError, match="report_type"):
        split_hcl_report(bytes(buf))


def test_extract_ak_missing() -> None:
    with pytest.raises(RuntimeDataMalformedError):
        extract_ak_from_runtime_data(b'{"keys":[]}')


def test_extract_ak_wrong_kid() -> None:
    with pytest.raises(RuntimeDataMalformedError):
        extract_ak_from_runtime_data(
            b'{"keys":[{"kty":"RSA","kid":"other","n":"AA","e":"AQAB"}]}'
        )


def test_parse_tpms_attest_bad_magic() -> None:
    with pytest.raises(TPMQuoteMalformedError, match="magic"):
        parse_tpms_attest(b"\x00" * 32)


def test_parse_tpms_attest_roundtrip() -> None:
    extra = b"E" * 32
    pcr = b"P" * 32
    q = parse_tpms_attest(build_tpms_attest(extra, pcr))
    assert q.extra_data == extra
    assert q.pcr_digest == pcr
    assert q.pcr_indices == (0, 1, 2)


# ── Negative path checks ───────────────────────────────────────────────


def test_ak_binding_mismatch(
    chain: SyntheticChain,
    manifest: SyntheticManifest,
    bundle: SyntheticBundle,
) -> None:
    spki_bytes = bytes.fromhex(SPKI_HEX)
    tag_bytes = bytes.fromhex(manifest.tag_hex)

    ak_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ak_pub = ak_priv.public_key()
    runtime_data = build_runtime_data(ak_pub)
    # Bind SNP to wrong rd32.
    snp_report = build_snp_body_with_rd32(chain, b"\x00" * 32)
    hcl = build_hcl_report(snp_report, runtime_data)

    pcrs = [bytes([i]) * 32 for i in range(3)]
    pcr_digest = hashlib.sha256(b"".join(pcrs)).digest()
    extra_data = hashlib.sha256(spki_bytes + tag_bytes).digest()
    quote_msg = build_tpms_attest(extra_data, pcr_digest)
    sig = ak_priv.sign(quote_msg, padding.PKCS1v15(), hashes.SHA256())

    env_dict = {
        "schema": "tresor.attestation/v1.az-snp-vtpm",
        "workload": WORKLOAD,
        "hcl_report_b64": base64.b64encode(hcl).decode("ascii"),
        "tpm_quote": {
            "message_b64": base64.b64encode(quote_msg).decode("ascii"),
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "pcrs_sha256_hex": [p.hex() for p in pcrs],
        },
        "vcek_chain_pem": chain.chain_pem,
        "tls_spki_sha256": SPKI_HEX,
        "workload_identity_tag": manifest.tag_hex,
        "workload_identity_manifest_jws": manifest.jws,
        "trust_bundle_url": TRUST_BUNDLE_URL,
        "issued_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "max_age_seconds": 600,
    }
    env = EnvelopeAzVTPM.from_dict(env_dict)
    with pytest.raises(AKBindingMismatchError):
        verify_az_vtpm(env, bundle.jws, bundle.release_root_pubkey, spki_bytes)


def test_qualifying_data_mismatch(az: AzFixture) -> None:
    # Re-pack a TPMS_ATTEST with the wrong extra_data.
    bad = build_tpms_attest(b"X" * 32, b"P" * 32)
    az.envelope_dict["tpm_quote"]["message_b64"] = base64.b64encode(bad).decode("ascii")
    env = EnvelopeAzVTPM.from_dict(az.envelope_dict)
    with pytest.raises(
        (TPMQuoteQualifyingDataMismatchError, TPMQuoteSignatureInvalidError)
    ):
        verify_az_vtpm(env, az.bundle.jws, az.bundle.release_root_pubkey, az.spki_bytes)


def test_pcr_digest_mismatch(az: AzFixture) -> None:
    # Tamper a PCR after the quote was signed.
    pcrs = list(az.envelope_dict["tpm_quote"]["pcrs_sha256_hex"])
    pcrs[0] = "ff" * 32
    az.envelope_dict["tpm_quote"]["pcrs_sha256_hex"] = pcrs
    env = EnvelopeAzVTPM.from_dict(az.envelope_dict)
    with pytest.raises(TPMQuotePCRDigestMismatchError):
        verify_az_vtpm(env, az.bundle.jws, az.bundle.release_root_pubkey, az.spki_bytes)


def test_signature_invalid(az: AzFixture) -> None:
    # Flip a bit in the signature.
    sig = bytearray(base64.b64decode(az.envelope_dict["tpm_quote"]["signature_b64"]))
    sig[0] ^= 0x01
    az.envelope_dict["tpm_quote"]["signature_b64"] = base64.b64encode(bytes(sig)).decode("ascii")
    env = EnvelopeAzVTPM.from_dict(az.envelope_dict)
    with pytest.raises(TPMQuoteSignatureInvalidError):
        verify_az_vtpm(env, az.bundle.jws, az.bundle.release_root_pubkey, az.spki_bytes)


# Re-export for other tests that wish to construct an Az fixture.
__all__ = ["build_az_fixture", "build_bundle", "build_manifest"]
