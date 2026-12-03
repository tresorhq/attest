import type { WorkloadManifest } from "../envelope.js";
import {
  AKBindingMismatchError,
  BundleMalformedError,
  EnvelopeMalformedError,
  IdentityTagNotAllowedError,
  MeasurementNotAllowedError,
  ReportDataMismatchError,
  SchemaMismatchError,
  SPKIMismatchError,
  TCBBelowFloorError,
  TPMQuotePCRPolicyMismatchError,
  WorkloadManifestMalformedError,
  WorkloadManifestMismatchError,
} from "../errors.js";
import { bytesToHex, hexToBytes } from "./b64url.js";
import { verifyBundle } from "./bundle.js";
import { verifyWorkloadManifest } from "./manifest.js";
import { equalBytes, sha256, verifySilicon } from "./silicon.js";
import { decodeBase64, runtimeAk, splitHcl, verifyQuote } from "./tpm.js";

interface HardwareEvidenceBase {
  readonly type: "hardware-seal-key";
  readonly schema: "tresor.seal-key-evidence/v1";
  readonly tls_spki_sha256: string;
  readonly workload_identity_tag: string;
  readonly workload_identity_manifest_jws: string;
  readonly trust_bundle_url: string;
  readonly workload: string;
  readonly report_data_hex: string;
  readonly vcek_chain_pem: string;
}

/** Wire-format evidence; no camel-case adapter is required. */
export type HardwareEvidence = HardwareEvidenceBase &
  (
    | { readonly profile: "snp"; readonly snp_report_b64: string }
    | {
        readonly profile: "az-snp-vtpm";
        readonly hcl_report_b64: string;
        /** DER SubjectPublicKeyInfo, standard base64. */
        readonly ak_pub_b64: string;
        readonly tpm_quote: {
          readonly message_b64: string;
          readonly signature_b64: string;
          /** Values in ascending signed PCR-selection order. */
          readonly pcrs_sha256_hex: readonly string[];
        };
      }
  );

export interface VerifyHardwareEvidenceOptions {
  readonly now?: Date;
  /** Required application policy; must match evidence, bundle, and manifest. */
  readonly expectedWorkload: string;
  /** Optional pin from an independently trusted source, not from this evidence. */
  readonly expectedTlsSpkiSha256?: string;
  /**
   * Optional Azure policy: exact selected PCR indices, each with an allowlist
   * of SHA-256 values. Without it, only PCR digest integrity is established.
   */
  readonly pcrPolicy?: Readonly<Record<number, readonly string[]>>;
}

export interface VerifiedHardwareEvidence {
  readonly profile: HardwareEvidence["profile"];
  readonly tlsSpkiSha256: string;
  readonly measurement: string;
  readonly workloadIdentityTag: string;
  readonly bundleVersion: number;
  readonly bundleValidUntil: Date;
  readonly workloadManifest: WorkloadManifest;
  /** Authenticated challenge bytes (SNP REPORT_DATA or TPM extraData). */
  readonly reportData: Uint8Array;
  /** Authenticated selected Azure PCR values, keyed by index. */
  readonly pcrsSha256?: Readonly<Record<number, string>>;
}

function object(value: unknown, field: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new EnvelopeMalformedError(`${field}: expected object`);
  }
  return value as Record<string, unknown>;
}

function string(value: unknown, field: string): string {
  if (typeof value !== "string" || !value.length) {
    throw new EnvelopeMalformedError(`${field}: expected nonempty string`);
  }
  return value;
}

function hex(value: unknown, size: number, field: string): Uint8Array {
  const text = string(value, field);
  if (text.length !== size * 2 || !/^[0-9a-f]+$/i.test(text)) {
    throw new EnvelopeMalformedError(`${field}: expected ${size}-byte hex`);
  }
  return hexToBytes(text);
}

/**
 * Pure browser hardware verifier. Trust comes exclusively from releaseRoot
 * and caller policy. No network, Node callbacks, or skip-verification mode.
 */
export async function verifyHardwareEvidence(
  evidence: unknown,
  bundleJws: string,
  releaseRoot: CryptoKey,
  expectedReportData: Uint8Array,
  options: VerifyHardwareEvidenceOptions,
): Promise<VerifiedHardwareEvidence> {
  // Snapshot mutable inputs before the first asynchronous operation.
  const e = object(evidence, "evidence");
  if (
    e.schema !== "tresor.seal-key-evidence/v1" ||
    e.type !== "hardware-seal-key"
  ) {
    throw new SchemaMismatchError(
      "expected hardware-seal-key / tresor.seal-key-evidence/v1",
    );
  }
  const profile = e.profile;
  if (profile !== "snp" && profile !== "az-snp-vtpm") {
    throw new SchemaMismatchError("unsupported hardware evidence profile");
  }
  if (
    !(expectedReportData instanceof Uint8Array) ||
    expectedReportData.length !== 64
  ) {
    throw new EnvelopeMalformedError(
      "expectedReportData must be exactly 64 bytes",
    );
  }
  const expected = new Uint8Array(expectedReportData);
  const now = new Date(options.now?.getTime() ?? Date.now());
  if (!Number.isFinite(now.getTime()))
    throw new EnvelopeMalformedError("now must be a valid Date");
  const expectedWorkload = string(options.expectedWorkload, "expectedWorkload");
  const workload = string(e.workload, "workload");
  const spki = hex(e.tls_spki_sha256, 32, "tls_spki_sha256");
  const tag = hex(e.workload_identity_tag, 32, "workload_identity_tag");
  const tagHex = bytesToHex(tag);
  const spkiHex = bytesToHex(spki);
  const claimedReportData = hex(e.report_data_hex, 64, "report_data_hex");
  const manifestJws = string(
    e.workload_identity_manifest_jws,
    "workload_identity_manifest_jws",
  );
  const chainPem = string(e.vcek_chain_pem, "vcek_chain_pem");
  string(e.trust_bundle_url, "trust_bundle_url"); // Informational only; never fetch a root from it.
  const pin =
    options.expectedTlsSpkiSha256 === undefined
      ? undefined
      : hex(options.expectedTlsSpkiSha256, 32, "expectedTlsSpkiSha256");
  const policy =
    options.pcrPolicy === undefined
      ? undefined
      : Object.entries(options.pcrPolicy).map(([index, values]) => {
          if (
            !/^(?:[0-9]|1[0-9]|2[0-3])$/.test(index) ||
            !Array.isArray(values) ||
            !values.length
          ) {
            throw new EnvelopeMalformedError(
              "pcrPolicy must map PCR indices 0..23 to nonempty value allowlists",
            );
          }
          return [
            Number(index),
            values.map((value) =>
              bytesToHex(hex(value, 32, "pcrPolicy value")),
            ),
          ] as const;
        });
  if (profile === "snp" && policy !== undefined) {
    throw new EnvelopeMalformedError(
      "pcrPolicy is only supported for az-snp-vtpm",
    );
  }
  const hcl =
    profile === "az-snp-vtpm"
      ? splitHcl(
          decodeBase64(
            string(e.hcl_report_b64, "hcl_report_b64"),
            "hcl_report_b64",
          ),
        )
      : undefined;
  const report =
    hcl?.report ??
    decodeBase64(string(e.snp_report_b64, "snp_report_b64"), "snp_report_b64");
  const quote =
    profile === "az-snp-vtpm" ? object(e.tpm_quote, "tpm_quote") : undefined;
  const quoteMessage = quote
    ? decodeBase64(string(quote.message_b64, "message_b64"), "message_b64")
    : undefined;
  const quoteSignature = quote
    ? decodeBase64(
        string(quote.signature_b64, "signature_b64"),
        "signature_b64",
      )
    : undefined;
  const akSpki = quote
    ? decodeBase64(string(e.ak_pub_b64, "ak_pub_b64"), "ak_pub_b64")
    : undefined;
  let pcrValues: Uint8Array[] | undefined;
  if (quote) {
    if (
      !Array.isArray(quote.pcrs_sha256_hex) ||
      quote.pcrs_sha256_hex.length > 24
    ) {
      throw new EnvelopeMalformedError(
        "pcrs_sha256_hex must be an array of at most 24 values",
      );
    }
    pcrValues = quote.pcrs_sha256_hex.map((value) =>
      hex(value, 32, "PCR value"),
    );
  }
  const bundle = await verifyBundle(bundleJws, releaseRoot, { now });
  if (workload !== expectedWorkload || bundle.workload !== expectedWorkload) {
    throw new WorkloadManifestMismatchError(
      "evidence/bundle workload differs from expectedWorkload",
    );
  }
  for (const value of Object.values(bundle.minTcb)) {
    if (!Number.isInteger(value) || value < 0 || value > 255) {
      throw new BundleMalformedError(
        "min_tcb floors must be integers in 0..255",
      );
    }
  }
  const silicon = await verifySilicon(
    report,
    chainPem,
    bundle.amdRootCaPem,
    now,
  );
  if (!bundle.allowedHwMeasurements.includes(silicon.measurement)) {
    throw new MeasurementNotAllowedError(
      "signed SNP measurement not allowed by trust bundle",
    );
  }
  if (!bundle.allowedWorkloadIdentityTags.includes(tagHex)) {
    throw new IdentityTagNotAllowedError(
      "workload identity tag not allowed by trust bundle",
    );
  }
  if (
    silicon.tcb.bootLoader < bundle.minTcb.bootLoader ||
    silicon.tcb.snp < bundle.minTcb.snp ||
    silicon.tcb.microcode < bundle.minTcb.microcode
  ) {
    throw new TCBBelowFloorError(
      "signed SNP REPORTED_TCB below trust bundle floor",
    );
  }
  let manifestKey = releaseRoot;
  const delegated = bundle.delegatedKeys?.workloadManifest;
  if (delegated) {
    if (delegated.alg && delegated.alg !== "EdDSA") {
      throw new WorkloadManifestMalformedError(
        "delegated workload-manifest key must use EdDSA",
      );
    }
    try {
      manifestKey = await crypto.subtle.importKey(
        "raw",
        new Uint8Array(
          hex(delegated.rawPubkeyHex, 32, "delegated manifest key"),
        ),
        "Ed25519",
        false,
        ["verify"],
      );
    } catch (error) {
      throw new WorkloadManifestMalformedError(
        `delegated manifest key: ${(error as Error).message}`,
      );
    }
  }
  const workloadManifest = await verifyWorkloadManifest(
    manifestJws,
    tagHex,
    expectedWorkload,
    manifestKey,
  );
  const bindingInput = new Uint8Array(64);
  bindingInput.set(spki);
  bindingInput.set(tag, 32);
  if (!equalBytes(expected.slice(0, 32), await sha256(bindingInput))) {
    throw new ReportDataMismatchError(
      "expectedReportData[0:32] does not bind SPKI digest and workload tag",
    );
  }
  let pcrsSha256: Record<number, string> | undefined;
  if (hcl && quoteMessage && quoteSignature && akSpki && pcrValues) {
    if (
      !equalBytes(silicon.reportData.slice(0, 32), await sha256(hcl.runtime))
    ) {
      throw new AKBindingMismatchError(
        "signed SNP report does not bind HCL runtime data",
      );
    }
    const ak = await runtimeAk(hcl.runtime, akSpki);
    const indices = await verifyQuote(
      quoteMessage,
      quoteSignature,
      pcrValues,
      ak,
      expected,
    );
    pcrsSha256 = {};
    indices.forEach((index, i) => {
      pcrsSha256![index] = bytesToHex(pcrValues[i]!);
    });
    if (
      policy !== undefined &&
      (policy.length !== indices.length ||
        policy.some(
          ([index, allowed]) => !allowed.includes(pcrsSha256![index] ?? ""),
        ))
    ) {
      throw new TPMQuotePCRPolicyMismatchError(
        "signed PCR selection/values do not satisfy caller policy",
      );
    }
  } else if (!equalBytes(silicon.reportData, expected)) {
    throw new ReportDataMismatchError(
      "signed SNP REPORT_DATA differs from expected 64-byte challenge",
    );
  }
  // The unauthenticated claim is only a consistency check, never signature proof.
  if (!equalBytes(claimedReportData, expected)) {
    throw new ReportDataMismatchError(
      "claimed report_data_hex differs from authenticated challenge",
    );
  }
  if (pin && !equalBytes(pin, spki))
    throw new SPKIMismatchError("SPKI digest differs from caller pin");
  return {
    profile,
    tlsSpkiSha256: spkiHex,
    measurement: silicon.measurement,
    workloadIdentityTag: tagHex,
    bundleVersion: bundle.version,
    bundleValidUntil: bundle.validUntil,
    workloadManifest,
    reportData: expected,
    ...(pcrsSha256 === undefined ? {} : { pcrsSha256 }),
  };
}
