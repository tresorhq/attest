"""Verifier and httpx transport for the Tresor attested-API-pinning protocol.

Quick start::

    import httpx
    from attest import AttestedTransport

    client = httpx.Client(transport=AttestedTransport())
    resp = client.get("https://api.tresor.co/v1/models")

The first request to a host runs the full §9.2 verifier; subsequent
requests reuse the cached verified tuple until the TLS certificate
rotates or the trust bundle expires.

If verification fails an :class:`AttestationError` subclass is raised
and no application data is exchanged.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._az_vtpm import verify_az_vtpm
from ._envelope import (
    ENVELOPE_SCHEMA_V1,
    ENVELOPE_SCHEMA_V1_AZ_VTPM,
    TRUST_BUNDLE_SCHEMA_V1,
    WORKLOAD_MANIFEST_SCHEMA_V1,
    AzVTPMQuote,
    Envelope,
    EnvelopeAzVTPM,
    MinTCB,
    TrustBundle,
    WorkloadManifest,
)
from ._errors import (
    AKBindingMismatchError,
    AMDRootMissingError,
    AttestationError,
    BundleExpiredError,
    BundleMalformedError,
    BundleSignatureError,
    EnvelopeMalformedError,
    HCLReportMalformedError,
    IdentityTagNotAllowedError,
    MeasurementNotAllowedError,
    ReportDataMismatchError,
    RuntimeDataMalformedError,
    SchemaMismatchError,
    SNPParseError,
    SNPReportSignatureError,
    SPKIMismatchError,
    TCBBelowFloorError,
    TPMQuoteMalformedError,
    TPMQuotePCRDigestMismatchError,
    TPMQuotePCRPolicyMismatchError,
    TPMQuoteQualifyingDataMismatchError,
    TPMQuoteSignatureInvalidError,
    VCEKChainInvalidError,
    WorkloadManifestMalformedError,
    WorkloadManifestMismatchError,
    WorkloadManifestSignatureInvalidError,
    WorkloadManifestTagMismatchError,
)
from ._release_root import load_bundled_release_root, load_release_root, parse_release_root
from ._verify import VerifiedTuple, verify
from .transport import AsyncAttestedTransport, AttestedTransport


def verify_envelope_json(
    envelope: Mapping[str, Any],
    bundle_jws: str,
    release_root_pubkey: Ed25519PublicKey,
    live_tls_spki: bytes,
    *,
    now: datetime | None = None,
    skip_chain_verify: bool = False,
) -> VerifiedTuple:
    """Schema-aware dispatcher.

    Routes ``tresor.attestation/v1`` envelopes to :func:`verify` and
    ``tresor.attestation/v1.az-snp-vtpm`` envelopes to the (currently
    unimplemented) Azure HCL vTPM verifier.

    The Python port of the Azure profile is tracked in
    ``docs/specs/proposed/azure-vtpm-attestation.md`` Phase G. Until it
    lands, customers consuming the production fleet from Python should
    use the Go SDK (``github.com/tresorhq/attest/go``) or fall back to
    schema=v1 when running against bare-metal SNP environments.
    """
    schema = envelope.get("schema")
    if schema == ENVELOPE_SCHEMA_V1:
        v1_envelope = Envelope.from_dict(envelope)
        return verify(
            v1_envelope,
            bundle_jws,
            release_root_pubkey,
            live_tls_spki,
            now=now,
            skip_chain_verify=skip_chain_verify,
        )
    if schema == ENVELOPE_SCHEMA_V1_AZ_VTPM:
        az_vtpm_envelope = EnvelopeAzVTPM.from_dict(envelope)
        return verify_az_vtpm(
            az_vtpm_envelope,
            bundle_jws,
            release_root_pubkey,
            live_tls_spki,
            now=now,
            skip_chain_verify=skip_chain_verify,
        )
    raise SchemaMismatchError(
        f"unknown envelope schema {schema!r} "
        f"(supported: {ENVELOPE_SCHEMA_V1!r}, {ENVELOPE_SCHEMA_V1_AZ_VTPM!r})"
    )

__version__ = "1.0.0rc2"

__all__ = [
    "ENVELOPE_SCHEMA_V1",
    "ENVELOPE_SCHEMA_V1_AZ_VTPM",
    "TRUST_BUNDLE_SCHEMA_V1",
    "WORKLOAD_MANIFEST_SCHEMA_V1",
    "AKBindingMismatchError",
    "AMDRootMissingError",
    "AsyncAttestedTransport",
    "AttestationError",
    "AttestedTransport",
    "AzVTPMQuote",
    "BundleExpiredError",
    "BundleMalformedError",
    "BundleSignatureError",
    "Envelope",
    "EnvelopeAzVTPM",
    "EnvelopeMalformedError",
    "HCLReportMalformedError",
    "IdentityTagNotAllowedError",
    "MeasurementNotAllowedError",
    "MinTCB",
    "ReportDataMismatchError",
    "RuntimeDataMalformedError",
    "SNPParseError",
    "SNPReportSignatureError",
    "SPKIMismatchError",
    "SchemaMismatchError",
    "TCBBelowFloorError",
    "TPMQuoteMalformedError",
    "TPMQuotePCRDigestMismatchError",
    "TPMQuotePCRPolicyMismatchError",
    "TPMQuoteQualifyingDataMismatchError",
    "TPMQuoteSignatureInvalidError",
    "TrustBundle",
    "VCEKChainInvalidError",
    "VerifiedTuple",
    "WorkloadManifest",
    "WorkloadManifestMalformedError",
    "WorkloadManifestMismatchError",
    "WorkloadManifestSignatureInvalidError",
    "WorkloadManifestTagMismatchError",
    "__version__",
    "load_bundled_release_root",
    "load_release_root",
    "parse_release_root",
    "verify",
    "verify_az_vtpm",
    "verify_envelope_json",
]
