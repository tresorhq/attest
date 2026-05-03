"""Typed exception hierarchy for attestation verification failures.

Mirrors the sentinel-error set in the Go reference verifier
(`attest/go/attest`). Each subclass corresponds to one rejection
reason in spec §9.2 so callers can branch on a single ``except`` clause
per failure mode.
"""

from __future__ import annotations


class AttestationError(Exception):
    """Base class for every attestation verification failure.

    Catching ``AttestationError`` is sufficient to refuse to talk to an
    untrusted endpoint. Catch a more specific subclass when you need to
    distinguish "the bundle is stale" from "this is the wrong binary".
    """


class SchemaMismatchError(AttestationError):
    """Envelope or trust-bundle ``schema`` field is not the expected v1 string."""


class EnvelopeMalformedError(AttestationError):
    """Attestation envelope is missing required fields or has malformed values."""


class BundleSignatureError(AttestationError):
    """Trust bundle JWS signature does not verify against the pinned release root key."""


class BundleExpiredError(AttestationError):
    """Trust bundle's ``valid_until`` is in the past (or ``issued_at`` is in the future)."""


class BundleMalformedError(AttestationError):
    """Trust bundle JWS is not parseable or its payload fails schema checks."""


class MeasurementNotAllowedError(AttestationError):
    """SNP MEASUREMENT field is not in the trust bundle's allowlist."""


class IdentityTagNotAllowedError(AttestationError):
    """``workload_identity_tag`` is not in the trust bundle's allowlist."""


class TCBBelowFloorError(AttestationError):
    """SNP REPORTED_TCB is below the trust bundle's ``min_tcb`` floor."""


class ReportDataMismatchError(AttestationError):
    """SNP REPORT_DATA is not ``SHA-256(spki || workload_identity_tag)``."""


class SPKIMismatchError(AttestationError):
    """Live TLS SubjectPublicKeyInfo hash does not match the attestation envelope."""


class SNPParseError(AttestationError):
    """SNP report binary is too short or otherwise unparseable."""


class VCEKChainInvalidError(AttestationError):
    """VCEK certificate chain does not chain up to the trust bundle's AMD root CA."""


class SNPReportSignatureError(AttestationError):
    """SNP report's ECDSA-P384 signature does not verify against the VCEK leaf."""


class AMDRootMissingError(AttestationError):
    """Trust bundle is missing the ``amd_root_ca_pem`` field required for chain verification."""


class WorkloadManifestSignatureInvalidError(AttestationError):
    """Workload-identity manifest JWS signature does not verify under the release root key."""


class WorkloadManifestTagMismatchError(AttestationError):
    """``SHA-256(workload_identity_manifest_jws)`` does not equal
    the envelope's ``workload_identity_tag``."""


class WorkloadManifestMismatchError(AttestationError):
    """Manifest's ``workload`` field disagrees with the envelope's ``workload`` field."""


class WorkloadManifestMalformedError(AttestationError):
    """Workload-identity manifest JWS is unparseable or has bad header/payload."""


__all__ = [
    "AMDRootMissingError",
    "AttestationError",
    "BundleExpiredError",
    "BundleMalformedError",
    "BundleSignatureError",
    "EnvelopeMalformedError",
    "IdentityTagNotAllowedError",
    "MeasurementNotAllowedError",
    "ReportDataMismatchError",
    "SNPParseError",
    "SNPReportSignatureError",
    "SPKIMismatchError",
    "SchemaMismatchError",
    "TCBBelowFloorError",
    "VCEKChainInvalidError",
    "WorkloadManifestMalformedError",
    "WorkloadManifestMismatchError",
    "WorkloadManifestSignatureInvalidError",
    "WorkloadManifestTagMismatchError",
]
