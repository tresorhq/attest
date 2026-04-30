/**
 * `@tresorhq/attest/web` — browser-safe entry point.
 *
 * Exposes the subset of the verifier that runs in any environment with a
 * WebCrypto Ed25519 implementation (modern browsers, Node ≥ 20). No
 * `node:*` imports, no X.509 / VCEK chain handling.
 *
 * What it covers (sufficient for chat-ui's "release-root verified" badge
 * and trust-bundle allowlist check):
 *   - parse + decode the attestation envelope JSON
 *   - verify the trust-bundle JWS (release-root signature + freshness)
 *   - verify the workload-identity manifest JWS (release-root signature
 *     + tag binding + workload binding)
 *   - decode the manifest payload without verifying (graceful degrade)
 *
 * What it does NOT cover (requires Node `node:crypto` + X509Certificate;
 * use the default `@tresorhq/attest` entry):
 *   - VCEK certificate-chain validation up to AMD root
 *   - SNP report ECDSA-P384 signature verification
 *   - REPORT_DATA / SPKI binding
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

export { verifyBundle, type VerifyBundleOptions } from "./bundle.js";
export {
  decodeManifestPayload,
  verifyWorkloadManifest,
} from "./manifest.js";
export { importReleaseRoot } from "./releaseRoot.js";
