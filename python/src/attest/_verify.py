"""Pure-function implementation of the spec §9.2 verifier.

Mirrors ``attest/go/attest.Verify``. Takes pre-fetched bytes,
returns a ``VerifiedTuple`` or raises an ``AttestationError`` subclass.
No I/O happens here; the network code lives in :mod:`.transport`.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509 import Certificate, load_pem_x509_certificates

from ._bundle import verify_bundle
from ._envelope import Envelope, WorkloadManifest
from ._errors import (
    AMDRootMissingError,
    EnvelopeMalformedError,
    IdentityTagNotAllowedError,
    MeasurementNotAllowedError,
    ReportDataMismatchError,
    SNPParseError,
    SPKIMismatchError,
    TCBBelowFloorError,
    VCEKChainInvalidError,
)
from ._manifest import verify_workload_manifest
from ._snp import measurement, report_data, reported_tcb, verify_report_signature


@dataclass(frozen=True, slots=True)
class VerifiedTuple:
    """The cacheable result of a successful verification.

    Callers should pin further requests to a host until any of these
    fields would change (e.g. the TLS certificate rotates → ``tls_spki_sha256``
    differs → re-verify).
    """

    tls_spki_sha256: str
    measurement: str
    workload_identity_tag: str
    bundle_version: int
    bundle_valid_until: datetime
    workload_manifest: WorkloadManifest


def verify(
    envelope: Envelope,
    bundle_jws: str,
    release_root_pubkey: Ed25519PublicKey,
    live_tls_spki: bytes,
    *,
    now: datetime | None = None,
    skip_chain_verify: bool = False,
) -> VerifiedTuple:
    """Run the seven §9.2 steps in order, raising on the first failure.

    Args:
        envelope: Parsed ``GET /attestation`` response.
        bundle_jws: Raw JWS string from ``envelope.trust_bundle_url``.
        release_root_pubkey: Pinned Ed25519 public key (from the bundled
            release-root file or supplied by the caller).
        live_tls_spki: Raw 32-byte SHA-256 of the ``SubjectPublicKeyInfo``
            in the leaf TLS certificate of the live connection.
        now: Reference time for expiry checks. Defaults to UTC now.
        skip_chain_verify: If True, skip the AMD VCEK chain + report
            signature checks. Only ever set this in tests; production
            callers must leave it False.
    """
    reference = now if now is not None else datetime.now(timezone.utc)

    # Step 1: verify trust bundle JWS, freshness, schema.
    bundle = verify_bundle(bundle_jws, release_root_pubkey, now=reference)

    # Step 2: parse SNP report.
    try:
        snp_report = base64.b64decode(envelope.snp_report_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise SNPParseError(f"snp_report_b64: {exc}") from exc

    measurement_hex = measurement(snp_report)
    rd = report_data(snp_report)
    tcb = reported_tcb(snp_report)

    # Step 3: VCEK chain + SNP report signature against AMD silicon.
    if not skip_chain_verify:
        if not bundle.amd_root_ca_pem.strip():
            raise AMDRootMissingError("trust bundle has empty amd_root_ca_pem")
        chain = _load_chain(envelope.vcek_chain_pem, "vcek_chain_pem")
        if not chain:
            raise VCEKChainInvalidError("envelope vcek_chain_pem contains no certificates")
        roots = _load_chain(bundle.amd_root_ca_pem, "amd_root_ca_pem")
        if not roots:
            raise AMDRootMissingError("amd_root_ca_pem contains no certificates")

        leaf = _pick_leaf(chain)
        _verify_chain(leaf, chain, roots)
        verify_report_signature(snp_report, leaf)

        # TCB floor — VCEK is bound to a TCB. We enforce REPORTED_TCB,
        # which is the platform-active TCB at attestation time, against
        # the bundle's min_tcb floor. This is the same field the Go
        # verifier checks.

    # Step 4: measurement allowlist.
    if measurement_hex not in bundle.allowed_hw_measurements:
        raise MeasurementNotAllowedError(
            f"SNP MEASUREMENT {measurement_hex} not in trust bundle allowlist "
            f"({len(bundle.allowed_hw_measurements)} entries)"
        )

    # Step 5: identity tag allowlist.
    if envelope.workload_identity_tag not in bundle.allowed_workload_identity_tags:
        raise IdentityTagNotAllowedError(
            f"workload_identity_tag {envelope.workload_identity_tag} not in trust bundle "
            f"allowlist ({len(bundle.allowed_workload_identity_tags)} entries)"
        )

    # Step 7 / 7a / 7b: workload-identity manifest binding
    # (spec workload-bound-attestation §6).
    #
    # Verify the in-image manifest JWS under the delegated workload-
    # manifest key (spec §10) when the bundle advertises one; otherwise
    # fall back to the release-root key for back-compat with bundles
    # signed before the two-tier model (pre-2026-05).
    manifest_key: Ed25519PublicKey = release_root_pubkey
    if (
        bundle.delegated_keys is not None
        and bundle.delegated_keys.workload_manifest is not None
    ):
        dk = bundle.delegated_keys.workload_manifest
        if dk.alg and dk.alg != "EdDSA":
            from ._errors import WorkloadManifestMalformedError

            raise WorkloadManifestMalformedError(
                f"delegated workload_manifest alg={dk.alg!r} (only EdDSA supported)"
            )
        try:
            raw = bytes.fromhex(dk.raw_pubkey_hex)
        except ValueError as exc:
            from ._errors import WorkloadManifestMalformedError

            raise WorkloadManifestMalformedError(
                f"delegated workload_manifest raw_pubkey_hex: {exc}"
            ) from exc
        if len(raw) != 32:
            from ._errors import WorkloadManifestMalformedError

            raise WorkloadManifestMalformedError(
                f"delegated workload_manifest raw_pubkey_hex wrong size: {len(raw)}"
            )
        manifest_key = Ed25519PublicKey.from_public_bytes(raw)
    workload_manifest = verify_workload_manifest(
        envelope.workload_identity_manifest_jws,
        envelope.workload_identity_tag,
        envelope.workload,
        manifest_key,
    )

    # Step 6: TCB floor.
    if (
        tcb.boot_loader < bundle.min_tcb.boot_loader
        or tcb.snp < bundle.min_tcb.snp
        or tcb.microcode < bundle.min_tcb.microcode
    ):
        raise TCBBelowFloorError(
            f"REPORTED_TCB(boot_loader={tcb.boot_loader}, snp={tcb.snp}, "
            f"microcode={tcb.microcode}) below min_tcb"
        )

    # Step 7: REPORT_DATA binding = SHA-256(spki || tag).
    try:
        spki_bytes = bytes.fromhex(envelope.tls_spki_sha256)
        tag_bytes = bytes.fromhex(envelope.workload_identity_tag)
    except ValueError as exc:
        raise EnvelopeMalformedError(f"tls_spki_sha256 / workload_identity_tag hex: {exc}") from exc
    expected_rd = hashlib.sha256(spki_bytes + tag_bytes).digest()
    # REPORT_DATA is 64 bytes; the binding occupies the leading 32.
    if rd[:32] != expected_rd:
        raise ReportDataMismatchError(
            "SNP REPORT_DATA[0:32] != SHA-256(tls_spki_sha256 || workload_identity_tag)"
        )

    # Step 8: live TLS SPKI matches envelope claim.
    if live_tls_spki != spki_bytes:
        raise SPKIMismatchError(
            "live TLS SubjectPublicKeyInfo SHA-256 does not match envelope.tls_spki_sha256"
        )

    return VerifiedTuple(
        tls_spki_sha256=envelope.tls_spki_sha256,
        measurement=measurement_hex,
        workload_identity_tag=envelope.workload_identity_tag,
        bundle_version=bundle.version,
        bundle_valid_until=bundle.valid_until,
        workload_manifest=workload_manifest,
    )


def _load_chain(pem: str, field_name: str) -> list[Certificate]:
    try:
        return list(load_pem_x509_certificates(pem.encode("utf-8")))
    except ValueError as exc:
        raise VCEKChainInvalidError(f"{field_name} not parseable: {exc}") from exc


def _pick_leaf(chain: list[Certificate]) -> Certificate:
    """Return the cert in *chain* that is not a CA, or the first if all are CAs.

    AMD's VCEK is the non-CA leaf in the chain. Mirrors the Go verifier's
    ``pickLeaf``.
    """
    for cert in chain:
        for ext in cert.extensions:
            if (
                ext.oid.dotted_string == "2.5.29.19"  # basicConstraints
                and getattr(ext.value, "ca", False) is False
            ):
                return cert
    return chain[0]


def _verify_chain(
    leaf: Certificate,
    chain: list[Certificate],
    roots: list[Certificate],
) -> None:
    """Walk leaf → root verifying each link's signature.

    We deliberately avoid ``cryptography.x509.verification`` because AMD
    certs use non-standard extensions that strict PKIX validators may
    reject. Instead we do the same operation the Go verifier does: build
    a path by issuer/subject lookup and verify each cert was directly
    issued by its parent.
    """
    by_subject: dict[bytes, Certificate] = {c.subject.public_bytes(): c for c in chain}
    for r in roots:
        by_subject[r.subject.public_bytes()] = r

    current = leaf
    seen: set[bytes] = set()
    for _ in range(8):  # depth limit — AMD chains are 3 deep
        issuer_name = current.issuer.public_bytes()
        if issuer_name == current.subject.public_bytes():
            # Reached a self-signed cert; must be one of our trusted roots.
            if not any(r.subject.public_bytes() == current.subject.public_bytes() for r in roots):
                raise VCEKChainInvalidError(
                    "chain reached a self-signed cert that is not the pinned AMD root"
                )
            return
        issuer = by_subject.get(issuer_name)
        if issuer is None:
            raise VCEKChainInvalidError("chain incomplete: issuer cert not found")
        try:
            current.verify_directly_issued_by(issuer)
        except (ValueError, InvalidSignature) as exc:
            raise VCEKChainInvalidError(
                f"chain link {current.subject.rfc4514_string()} -> "
                f"{issuer.subject.rfc4514_string()}: {exc}"
            ) from exc
        if issuer.subject.public_bytes() in seen:
            raise VCEKChainInvalidError("chain contains a cycle")
        seen.add(current.subject.public_bytes())
        current = issuer
    raise VCEKChainInvalidError("chain depth exceeded 8 — refusing to continue")


__all__ = ["VerifiedTuple", "verify"]
