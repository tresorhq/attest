/**
 * @tresorhq/attest — client-side verifier for the Tresor attested-API-pinning
 * protocol. See README.md.
 */

export const VERSION = "0.1.0-alpha.1";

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
} from "./envelope.js";

export {
  AttestationError,
  AMDRootMissingError,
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
} from "./errors.js";

export { verifyWorkloadManifest } from "./manifest.js";

export { loadBundledReleaseRoot, parseReleaseRoot } from "./releaseRoot.js";

export { verify, type VerifiedTuple, type VerifyOptions } from "./verify.js";

export {
  verifyBundle,
  signBundle,
  type VerifyBundleOptions,
} from "./bundle.js";

export {
  measurement as snpMeasurement,
  reportData as snpReportData,
  reportedTcb as snpReportedTcb,
  verifyReportSignature,
  encodeReportSignature,
  type ReportedTcb,
} from "./snp.js";

export {
  createAttestedFetch,
  type AttestedFetch,
  type AttestedFetchOptions,
} from "./fetch.js";
