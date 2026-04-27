"""Verifier and httpx transport for the Tresor attested-API-pinning protocol.

Quick start::

    import httpx
    from attest import AttestedTransport

    client = httpx.Client(transport=AttestedTransport())
    resp = client.get("https://api.trytresor.com/v1/models")

The first request to a host runs the full §9.2 verifier; subsequent
requests reuse the cached verified tuple until the TLS certificate
rotates or the trust bundle expires.

If verification fails an :class:`AttestationError` subclass is raised
and no application data is exchanged.
"""

from __future__ import annotations

from ._envelope import (
    ENVELOPE_SCHEMA_V1,
    TRUST_BUNDLE_SCHEMA_V1,
    WORKLOAD_MANIFEST_SCHEMA_V1,
    Envelope,
    MinTCB,
    TrustBundle,
    WorkloadManifest,
)
from ._errors import (
    AMDRootMissingError,
    AttestationError,
    BundleExpiredError,
    BundleMalformedError,
    BundleSignatureError,
    EnvelopeMalformedError,
    IdentityTagNotAllowedError,
    MeasurementNotAllowedError,
    ReportDataMismatchError,
    SchemaMismatchError,
    SNPParseError,
    SNPReportSignatureError,
    SPKIMismatchError,
    TCBBelowFloorError,
    VCEKChainInvalidError,
    WorkloadManifestMalformedError,
    WorkloadManifestMismatchError,
    WorkloadManifestSignatureInvalidError,
    WorkloadManifestTagMismatchError,
)
from ._release_root import load_bundled_release_root, parse_release_root
from ._verify import VerifiedTuple, verify
from .transport import AsyncAttestedTransport, AttestedTransport

__version__ = "0.1.0a1"

__all__ = [
    "ENVELOPE_SCHEMA_V1",
    "TRUST_BUNDLE_SCHEMA_V1",
    "WORKLOAD_MANIFEST_SCHEMA_V1",
    "AMDRootMissingError",
    "AsyncAttestedTransport",
    "AttestationError",
    "AttestedTransport",
    "BundleExpiredError",
    "BundleMalformedError",
    "BundleSignatureError",
    "Envelope",
    "EnvelopeMalformedError",
    "IdentityTagNotAllowedError",
    "MeasurementNotAllowedError",
    "MinTCB",
    "ReportDataMismatchError",
    "SNPParseError",
    "SNPReportSignatureError",
    "SPKIMismatchError",
    "SchemaMismatchError",
    "TCBBelowFloorError",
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
    "parse_release_root",
    "verify",
]
