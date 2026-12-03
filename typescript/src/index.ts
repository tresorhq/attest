/**
 * @tresorhq/attest — client-side verifier for the Tresor attested-API-pinning
 * protocol. See README.md.
 */

export const VERSION = "1.0.0-rc.1";

export {
  ENVELOPE_SCHEMA_V1,
  ENVELOPE_SCHEMA_V1_AZ_VTPM,
  TRUST_BUNDLE_SCHEMA_V1,
  WORKLOAD_MANIFEST_SCHEMA_V1,
  parseEnvelope,
  parseEnvelopeAzVTPM,
  parseTrustBundle,
  type AzVTPMQuote,
  type Envelope,
  type EnvelopeAzVTPM,
  type MinTCB,
  type TrustBundle,
  type WorkloadManifest,
} from "./envelope.js";

export {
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
} from "./errors.js";

export { verifyWorkloadManifest } from "./manifest.js";

export {
  loadBundledReleaseRoot,
  loadReleaseRoot,
  parseReleaseRoot,
  type ReleaseRootInput,
} from "./releaseRoot.js";

export { verify, type VerifiedTuple, type VerifyOptions } from "./verify.js";

export { verifyAzVTPM } from "./azVtpm.js";

import {
  ENVELOPE_SCHEMA_V1,
  ENVELOPE_SCHEMA_V1_AZ_VTPM,
  parseEnvelope,
  parseEnvelopeAzVTPM,
} from "./envelope.js";
import { SchemaMismatchError } from "./errors.js";
import {
  verify as verifyV1,
  type VerifiedTuple as VerifiedTupleV1,
  type VerifyOptions as VerifyOptionsV1,
} from "./verify.js";
import { verifyAzVTPM } from "./azVtpm.js";

/**
 * Schema-aware dispatcher.
 *
 * Routes `tresor.attestation/v1` envelopes to {@link verify} and
 * `tresor.attestation/v1.az-snp-vtpm` envelopes to the (currently
 * unimplemented) Azure HCL vTPM verifier.
 *
 * The TypeScript port of the Azure profile is tracked in
 * `docs/specs/proposed/azure-vtpm-attestation.md` Phase H. Until it
 * lands, browser/Node clients consuming the production fleet should
 * use the Go SDK (server-side) or fall back to schema=v1 when running
 * against bare-metal SNP environments.
 */
export function verifyEnvelopeJson(
  envelope: unknown,
  bundleJws: string,
  releaseRootPubKey: import("node:crypto").KeyObject,
  liveTlsSpki: Uint8Array,
  options: VerifyOptionsV1 = {},
): VerifiedTupleV1 {
  const schema =
    typeof envelope === "object" && envelope !== null && "schema" in envelope
      ? (envelope as { schema?: unknown }).schema
      : undefined;
  if (schema === ENVELOPE_SCHEMA_V1) {
    const parsed = parseEnvelope(envelope);
    return verifyV1(parsed, bundleJws, releaseRootPubKey, liveTlsSpki, options);
  }
  if (schema === ENVELOPE_SCHEMA_V1_AZ_VTPM) {
    const parsed = parseEnvelopeAzVTPM(envelope);
    return verifyAzVTPM(
      parsed,
      bundleJws,
      releaseRootPubKey,
      liveTlsSpki,
      options,
    );
  }
  throw new SchemaMismatchError(
    `unknown envelope schema ${JSON.stringify(schema)} ` +
      `(supported: ${ENVELOPE_SCHEMA_V1}, ${ENVELOPE_SCHEMA_V1_AZ_VTPM})`,
  );
}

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
