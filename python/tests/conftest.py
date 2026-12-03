"""Shared fixtures: synthetic AMD chain, signed SNP report, signed bundle.

These are *synthetic* fixtures generated at test time. They follow the
same shape as real AMD evidence (ECDSA-P384 chain, AMD-format ECDSA
signature region in the SNP report, EdDSA JWS for the bundle) so the
verifier code paths are exercised end-to-end without any checked-in
binary blobs.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from attest._snp import encode_report_signature

# ── Constants the synthetic data has to satisfy ─────────────────────────

SPKI_HEX = "11" * 32  # 64-char hex, deterministic
TAG_HEX = "22" * 32
MEASUREMENT_HEX = "ab" * 48  # 96-char hex
WORKLOAD = "router"
TRUST_BUNDLE_URL = "https://trust.example.test/api/router.json"


@dataclass
class SyntheticChain:
    root_cert: x509.Certificate
    root_pem: str
    leaf_cert: x509.Certificate
    leaf_key: ec.EllipticCurvePrivateKey
    chain_pem: str  # leaf + intermediate, no root


def _self_sign(
    subject_cn: str, key: ec.EllipticCurvePrivateKey, *, ca: bool, valid_days: int
) -> x509.Certificate:
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA384())
    )


def _sign_with(
    subject_cn: str,
    subject_key: ec.EllipticCurvePrivateKey,
    issuer_cert: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    *,
    ca: bool,
    valid_days: int,
) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(issuer_cert.subject)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA384())
    )


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


@pytest.fixture
def chain() -> SyntheticChain:
    """3-cert chain: synthetic AMD root → ASK intermediate → VCEK leaf."""
    root_key = ec.generate_private_key(ec.SECP384R1())
    root = _self_sign("Synthetic AMD ARK", root_key, ca=True, valid_days=3650)

    ask_key = ec.generate_private_key(ec.SECP384R1())
    ask = _sign_with("Synthetic ASK", ask_key, root, root_key, ca=True, valid_days=1825)

    vcek_key = ec.generate_private_key(ec.SECP384R1())
    vcek = _sign_with("Synthetic VCEK", vcek_key, ask, ask_key, ca=False, valid_days=365)

    chain_pem = _pem(vcek) + _pem(ask)
    return SyntheticChain(
        root_cert=root,
        root_pem=_pem(root),
        leaf_cert=vcek,
        leaf_key=vcek_key,
        chain_pem=chain_pem,
    )


@dataclass
class SyntheticReport:
    raw: bytes
    measurement_hex: str
    report_data_b32: bytes  # the leading 32 bytes of REPORT_DATA we bound


def build_snp_report(
    chain: SyntheticChain,
    *,
    spki_hex: str = SPKI_HEX,
    tag_hex: str = TAG_HEX,
    measurement_hex: str = MEASUREMENT_HEX,
    boot_loader: int = 1,
    snp_tcb: int = 5,
    microcode: int = 100,
) -> SyntheticReport:
    """Build a minimally well-formed SNP report and sign it with the leaf."""
    body = bytearray(0x2A0)
    # MEASUREMENT
    body[0x90 : 0x90 + 48] = bytes.fromhex(measurement_hex)
    # REPORT_DATA
    rd_full = bytearray(64)
    rd_full[:32] = hashlib.sha256(bytes.fromhex(spki_hex) + bytes.fromhex(tag_hex)).digest()
    body[0x50 : 0x50 + 64] = bytes(rd_full)
    # REPORTED_TCB at 0x180 — boot_loader, tee, _, _, _, _, snp, microcode
    body[0x180] = boot_loader
    body[0x181] = 0
    body[0x186] = snp_tcb
    body[0x187] = microcode

    # Sign body[0:0x2A0] with the VCEK leaf (ECDSA-P384, SHA-384).
    sig = chain.leaf_key.sign(bytes(body), ec.ECDSA(hashes.SHA384()))
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    r_int, s_int = decode_dss_signature(sig)
    return SyntheticReport(
        raw=encode_report_signature(bytes(body), r_int, s_int),
        measurement_hex=measurement_hex,
        report_data_b32=bytes(rd_full[:32]),
    )


@pytest.fixture
def snp_report(chain: SyntheticChain) -> SyntheticReport:
    return build_snp_report(chain)


@dataclass
class SyntheticBundle:
    jws: str
    payload: dict
    release_root_pubkey: ed25519.Ed25519PublicKey
    release_root_privkey: ed25519.Ed25519PrivateKey


@pytest.fixture
def release_root_priv() -> ed25519.Ed25519PrivateKey:
    """Single release-root keypair shared across bundle + manifest fixtures."""
    return ed25519.Ed25519PrivateKey.generate()


@dataclass
class SyntheticManifest:
    jws: str
    tag_hex: str
    payload: dict


def build_manifest(
    priv: ed25519.Ed25519PrivateKey,
    *,
    workload: str = WORKLOAD,
    version: str = "v1.42.3",
    image_digest: str = "sha256:" + "0e" * 32,
    binary_digest: str = "sha256:" + "a1" * 32,
) -> SyntheticManifest:
    from attest._bundle import sign_bundle  # reuse: same EdDSA JWS shape

    payload = {
        "schema": "workload-identity/v1",
        "workload": workload,
        "version": version,
        "image_digest": image_digest,
        "binary_digest": binary_digest,
        "build_metadata": {"git_commit": "f00ba7", "builder": "tests"},
    }
    jws = sign_bundle(payload, priv)
    tag = hashlib.sha256(jws.encode("ascii")).hexdigest()
    return SyntheticManifest(jws=jws, tag_hex=tag, payload=payload)


@pytest.fixture
def manifest(release_root_priv: ed25519.Ed25519PrivateKey) -> SyntheticManifest:
    return build_manifest(release_root_priv)


# PCR values the synthetic Azure vTPM quote carries (PCRs 0..2).
AZ_PCR_POLICY: dict[str, list[str]] = {str(i): [bytes([i]).hex() * 32] for i in range(3)}


def build_bundle(
    chain: SyntheticChain,
    *,
    allowed_vtpm_pcrs: dict[str, list[str]] | None = AZ_PCR_POLICY,
    measurement_hex: str = MEASUREMENT_HEX,
    tag_hex: str = TAG_HEX,
    valid_days: int = 30,
    boot_loader_min: int = 0,
    snp_min: int = 0,
    microcode_min: int = 0,
    issued_offset: timedelta = timedelta(minutes=-5),
    workload: str = WORKLOAD,
    release_root_priv: ed25519.Ed25519PrivateKey | None = None,
) -> SyntheticBundle:
    from attest._bundle import sign_bundle

    priv = release_root_priv or ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    now = datetime.now(timezone.utc)
    payload = {
        "schema": "tresor.trust-bundle/v1",
        "version": 1,
        "workload": workload,
        "issued_at": (now + issued_offset).isoformat().replace("+00:00", "Z"),
        "valid_until": (now + timedelta(days=valid_days)).isoformat().replace("+00:00", "Z"),
        "allowed_hw_measurements": [measurement_hex],
        "allowed_workload_identity_tags": [tag_hex],
        "min_tcb": {
            "boot_loader": boot_loader_min,
            "snp": snp_min,
            "microcode": microcode_min,
        },
        "amd_root_ca_pem": chain.root_pem,
        "receipt_jwks": {"keys": []},
    }
    if allowed_vtpm_pcrs is not None:
        payload["allowed_vtpm_pcrs"] = allowed_vtpm_pcrs
    jws = sign_bundle(payload, priv)
    return SyntheticBundle(
        jws=jws,
        payload=payload,
        release_root_pubkey=pub,
        release_root_privkey=priv,
    )


@pytest.fixture
def bundle(
    chain: SyntheticChain,
    release_root_priv: ed25519.Ed25519PrivateKey,
    manifest: SyntheticManifest,
) -> SyntheticBundle:
    return build_bundle(chain, tag_hex=manifest.tag_hex, release_root_priv=release_root_priv)


@pytest.fixture
def envelope_dict(
    chain: SyntheticChain,
    manifest: SyntheticManifest,
) -> dict:
    snp_report = build_snp_report(chain, tag_hex=manifest.tag_hex)
    return {
        "schema": "tresor.attestation/v1",
        "workload": WORKLOAD,
        "snp_report_b64": base64.b64encode(snp_report.raw).decode("ascii"),
        "vcek_chain_pem": chain.chain_pem,
        "tls_spki_sha256": SPKI_HEX,
        "workload_identity_tag": manifest.tag_hex,
        "workload_identity_manifest_jws": manifest.jws,
        "trust_bundle_url": TRUST_BUNDLE_URL,
        "issued_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "max_age_seconds": 600,
    }
