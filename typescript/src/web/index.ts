/**
 * `@tresorhq/attest/web` — browser-safe entry point.
 *
 * Uses WebCrypto Ed25519, ECDSA-P384 and RSA for signed bundles,
 * manifests, VCEK chains, and challenged SNP / Azure vTPM evidence.
 * No Node imports or network I/O. It cannot inspect a browser's TLS SPKI.
 */

export {
  ENVELOPE_SCHEMA_V1,
  TRUST_BUNDLE_SCHEMA_V1,
  WORKLOAD_MANIFEST_SCHEMA_V1,
  parseEnvelope,
  parseTrustBundle,
  type Envelope,
  type MinTCB,
  type TrustBundle,
  type WorkloadManifest,
} from "../envelope.js";

export {
  AttestationError,
  BundleExpiredError,
  BundleMalformedError,
  BundleSignatureError,
  EnvelopeMalformedError,
  IdentityTagNotAllowedError,
  MeasurementNotAllowedError,
  SchemaMismatchError,
  WorkloadManifestMalformedError,
  WorkloadManifestMismatchError,
  WorkloadManifestSignatureInvalidError,
  WorkloadManifestTagMismatchError,
} from "../errors.js";

export {
  AKBindingMismatchError,
  AMDRootMissingError,
  HCLReportMalformedError,
  ReportDataMismatchError,
  RuntimeDataMalformedError,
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
} from "../errors.js";

export { verifyBundle, type VerifyBundleOptions } from "./bundle.js";
export {
  decodeManifestPayload,
  verifyWorkloadManifest,
} from "./manifest.js";
export { importReleaseRoot } from "./releaseRoot.js";
export {
  verifyHardwareEvidence,
  type HardwareEvidence,
  type VerifiedHardwareEvidence,
  type VerifyHardwareEvidenceOptions,
} from "./hardware.js";
