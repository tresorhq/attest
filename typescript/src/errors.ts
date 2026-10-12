/**
 * AttestationError hierarchy. One class per spec §9.2 failure mode.
 *
 * Mirrors `attest (Python)/_errors.py` and
 * `attest/go/attest/attest.go`.
 */

export class AttestationError extends Error {
  override name = "AttestationError";
}

export class EnvelopeMalformedError extends AttestationError {
  override name = "EnvelopeMalformedError";
}

export class BundleMalformedError extends AttestationError {
  override name = "BundleMalformedError";
}

export class BundleSignatureError extends AttestationError {
  override name = "BundleSignatureError";
}

export class BundleExpiredError extends AttestationError {
  override name = "BundleExpiredError";
}

export class SchemaMismatchError extends AttestationError {
  override name = "SchemaMismatchError";
}

export class SNPParseError extends AttestationError {
  override name = "SNPParseError";
}

export class SNPReportSignatureError extends AttestationError {
  override name = "SNPReportSignatureError";
}

export class VCEKChainInvalidError extends AttestationError {
  override name = "VCEKChainInvalidError";
}

export class AMDRootMissingError extends AttestationError {
  override name = "AMDRootMissingError";
}

export class MeasurementNotAllowedError extends AttestationError {
  override name = "MeasurementNotAllowedError";
}

export class IdentityTagNotAllowedError extends AttestationError {
  override name = "IdentityTagNotAllowedError";
}

export class TCBBelowFloorError extends AttestationError {
  override name = "TCBBelowFloorError";
}

export class ReportDataMismatchError extends AttestationError {
  override name = "ReportDataMismatchError";
}

export class SPKIMismatchError extends AttestationError {
  override name = "SPKIMismatchError";
}

export class WorkloadManifestSignatureInvalidError extends AttestationError {
  override name = "WorkloadManifestSignatureInvalidError";
}

export class WorkloadManifestTagMismatchError extends AttestationError {
  override name = "WorkloadManifestTagMismatchError";
}

export class WorkloadManifestMismatchError extends AttestationError {
  override name = "WorkloadManifestMismatchError";
}

export class WorkloadManifestMalformedError extends AttestationError {
  override name = "WorkloadManifestMalformedError";
}

// ── Azure HCL vTPM profile (tresor.attestation/v1.az-snp-vtpm) ─────────

export class HCLReportMalformedError extends AttestationError {
  override name = "HCLReportMalformedError";
}

export class AKBindingMismatchError extends AttestationError {
  override name = "AKBindingMismatchError";
}

export class RuntimeDataMalformedError extends AttestationError {
  override name = "RuntimeDataMalformedError";
}

export class TPMQuoteMalformedError extends AttestationError {
  override name = "TPMQuoteMalformedError";
}

export class TPMQuoteQualifyingDataMismatchError extends AttestationError {
  override name = "TPMQuoteQualifyingDataMismatchError";
}

export class TPMQuotePCRDigestMismatchError extends AttestationError {
  override name = "TPMQuotePCRDigestMismatchError";
}

export class TPMQuoteSignatureInvalidError extends AttestationError {
  override name = "TPMQuoteSignatureInvalidError";
}

export class TPMQuotePCRPolicyMismatchError extends AttestationError {
  override name = "TPMQuotePCRPolicyMismatchError";
}
