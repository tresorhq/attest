/**
 * Typed views over the spec §7 attestation envelope and §8 trust bundle.
 */

import {
  BundleMalformedError,
  EnvelopeMalformedError,
  SchemaMismatchError,
} from "./errors.js";

export const ENVELOPE_SCHEMA_V1 = "tresor.attestation/v1";
export const ENVELOPE_SCHEMA_V1_AZ_VTPM = "tresor.attestation/v1.az-snp-vtpm";
export const TRUST_BUNDLE_SCHEMA_V1 = "tresor.trust-bundle/v1";
export const WORKLOAD_MANIFEST_SCHEMA_V1 = "workload-identity/v1";

/** The JSON returned by `GET /attestation` (spec §7). */
export interface Envelope {
  readonly schema: string;
  readonly workload: string;
  readonly snpReportB64: string;
  readonly vcekChainPem: string;
  /** lowercase hex */
  readonly tlsSpkiSha256: string;
  /** lowercase hex */
  readonly workloadIdentityTag: string;
  /** Compact-JWS (EdDSA) of the workload identity manifest (spec §6). */
  readonly workloadIdentityManifestJws: string;
  readonly trustBundleUrl: string;
  readonly issuedAt: string;
  readonly maxAgeSeconds: number;
}

/** Decoded payload of `workload_identity_manifest_jws` (spec §6). */
export interface WorkloadManifest {
  readonly schema: string;
  readonly workload: string;
  readonly version: string;
  readonly imageDigest: string;
  readonly binaryDigest: string;
  readonly buildMetadata: Readonly<Record<string, unknown>>;
}

export interface MinTCB {
  readonly bootLoader: number;
  readonly snp: number;
  readonly microcode: number;
}

/** The JSON payload of the trust-bundle JWS (spec §8). */
export interface TrustBundle {
  readonly schema: string;
  readonly version: number;
  readonly workload: string;
  readonly issuedAt: Date;
  readonly validUntil: Date;
  readonly allowedHwMeasurements: readonly string[];
  readonly allowedWorkloadIdentityTags: readonly string[];
  readonly minTcb: MinTCB;
  readonly amdRootCaPem: string;
  readonly receiptJwks: Readonly<Record<string, unknown>>;
  /**
   * Two-tier delegation (spec §10, added 2026-05). When set, the SDK
   * verifies the in-image workload-identity manifest JWS under
   * `delegatedKeys.workloadManifest` instead of under the bundle
   * signing key (release root). Older bundles omit this field; SDKs
   * then fall back to the release-root key (single-key model).
   */
  readonly delegatedKeys?: DelegatedKeys;
  /**
   * Approved Azure vTPM PCR values: PCR index -> allowed SHA-256 values.
   * Required to verify a `v1.az-snp-vtpm` envelope; unused by `v1`.
   */
  readonly allowedVtpmPcrs?: Readonly<Record<number, readonly string[]>>;
}

/** An Ed25519 key delegated by the bundle's release-root key. */
export interface DelegatedKey {
  readonly kid: string;
  readonly alg: string;
  readonly rawPubkeyHex: string;
}

/** Keys the release-root authorizes via this bundle (spec §10). */
export interface DelegatedKeys {
  readonly workloadManifest?: DelegatedKey;
}

function asString(v: unknown, field: string): string {
  if (typeof v !== "string") {
    throw new EnvelopeMalformedError(
      `field ${field}: expected string, got ${typeof v}`,
    );
  }
  return v;
}

function asNumber(v: unknown, field: string): number {
  if (typeof v !== "number" || !Number.isFinite(v)) {
    throw new EnvelopeMalformedError(
      `field ${field}: expected finite number, got ${typeof v}`,
    );
  }
  return v;
}

export function parseEnvelope(raw: unknown): Envelope {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new EnvelopeMalformedError("envelope is not a JSON object");
  }
  const r = raw as Record<string, unknown>;
  let env: Envelope;
  try {
    env = {
      schema: asString(r["schema"], "schema"),
      workload: asString(r["workload"], "workload"),
      snpReportB64: asString(r["snp_report_b64"], "snp_report_b64"),
      vcekChainPem: asString(r["vcek_chain_pem"], "vcek_chain_pem"),
      tlsSpkiSha256: asString(
        r["tls_spki_sha256"],
        "tls_spki_sha256",
      ).toLowerCase(),
      workloadIdentityTag: asString(
        r["workload_identity_tag"],
        "workload_identity_tag",
      ).toLowerCase(),
      workloadIdentityManifestJws: asString(
        r["workload_identity_manifest_jws"],
        "workload_identity_manifest_jws",
      ),
      trustBundleUrl: asString(r["trust_bundle_url"], "trust_bundle_url"),
      issuedAt: asString(r["issued_at"], "issued_at"),
      maxAgeSeconds: asNumber(r["max_age_seconds"], "max_age_seconds"),
    };
  } catch (e) {
    if (e instanceof EnvelopeMalformedError) throw e;
    throw new EnvelopeMalformedError(`envelope: ${(e as Error).message}`);
  }
  if (env.schema !== ENVELOPE_SCHEMA_V1) {
    throw new SchemaMismatchError(
      `envelope schema ${env.schema} != ${ENVELOPE_SCHEMA_V1}`,
    );
  }
  return env;
}

function asNum(v: unknown, field: string): number {
  if (typeof v !== "number" || !Number.isFinite(v)) {
    throw new BundleMalformedError(`min_tcb.${field}: expected number`);
  }
  return v;
}

export function parseTrustBundle(raw: unknown): TrustBundle {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new BundleMalformedError("trust bundle payload is not a JSON object");
  }
  const r = raw as Record<string, unknown>;
  const schema = r["schema"];
  if (typeof schema !== "string") {
    throw new BundleMalformedError(
      "trust bundle schema missing or not a string",
    );
  }
  if (schema !== TRUST_BUNDLE_SCHEMA_V1) {
    throw new SchemaMismatchError(
      `trust bundle schema ${schema} != ${TRUST_BUNDLE_SCHEMA_V1}`,
    );
  }
  if (
    typeof r["version"] !== "number" ||
    typeof r["workload"] !== "string" ||
    typeof r["issued_at"] !== "string" ||
    typeof r["valid_until"] !== "string" ||
    !Array.isArray(r["allowed_hw_measurements"]) ||
    !Array.isArray(r["allowed_workload_identity_tags"]) ||
    typeof r["min_tcb"] !== "object" ||
    r["min_tcb"] === null
  ) {
    throw new BundleMalformedError("trust bundle missing required fields");
  }
  const minTcbRaw = r["min_tcb"] as Record<string, unknown>;
  const bundle: TrustBundle = {
    schema,
    version: r["version"] as number,
    workload: r["workload"] as string,
    issuedAt: parseRfc3339(r["issued_at"] as string),
    validUntil: parseRfc3339(r["valid_until"] as string),
    allowedHwMeasurements: (r["allowed_hw_measurements"] as unknown[]).map(
      (x) => String(x).toLowerCase(),
    ),
    allowedWorkloadIdentityTags: (
      r["allowed_workload_identity_tags"] as unknown[]
    ).map((x) => String(x).toLowerCase()),
    minTcb: {
      bootLoader: asNum(minTcbRaw["boot_loader"], "boot_loader"),
      snp: asNum(minTcbRaw["snp"], "snp"),
      microcode: asNum(minTcbRaw["microcode"], "microcode"),
    },
    amdRootCaPem:
      typeof r["amd_root_ca_pem"] === "string"
        ? (r["amd_root_ca_pem"] as string)
        : "",
    receiptJwks:
      typeof r["receipt_jwks"] === "object" && r["receipt_jwks"] !== null
        ? (r["receipt_jwks"] as Record<string, unknown>)
        : {},
    ...parseDelegatedKeys(r["delegated_keys"]),
    ...parseAllowedVtpmPcrs(r["allowed_vtpm_pcrs"]),
  };
  return bundle;
}

function parseAllowedVtpmPcrs(raw: unknown): {
  allowedVtpmPcrs?: Record<number, readonly string[]>;
} {
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new BundleMalformedError("allowed_vtpm_pcrs is not an object");
  }
  const allowedVtpmPcrs: Record<number, readonly string[]> = {};
  for (const [index, values] of Object.entries(raw)) {
    if (
      !/^(?:[0-9]|1[0-9]|2[0-3])$/.test(index) ||
      !Array.isArray(values) ||
      values.length === 0 ||
      !values.every((v) => typeof v === "string" && /^[0-9a-f]{64}$/.test(v))
    ) {
      throw new BundleMalformedError(
        `allowed_vtpm_pcrs[${index}]: expected a PCR index 0..23 with a non-empty list of lowercase SHA-256 hex`,
      );
    }
    allowedVtpmPcrs[Number(index)] = values as string[];
  }
  return { allowedVtpmPcrs };
}

function parseDelegatedKeys(raw: unknown): { delegatedKeys?: DelegatedKeys } {
  if (raw === undefined || raw === null) return {};
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw new BundleMalformedError(
      "trust bundle delegated_keys is not an object",
    );
  }
  const r = raw as Record<string, unknown>;
  const wmRaw = r["workload_manifest"];
  if (wmRaw === undefined || wmRaw === null) {
    return { delegatedKeys: {} };
  }
  if (typeof wmRaw !== "object" || Array.isArray(wmRaw)) {
    throw new BundleMalformedError(
      "trust bundle delegated_keys.workload_manifest is not an object",
    );
  }
  const wm = wmRaw as Record<string, unknown>;
  if (
    typeof wm["kid"] !== "string" ||
    typeof wm["alg"] !== "string" ||
    typeof wm["raw_pubkey_hex"] !== "string"
  ) {
    throw new BundleMalformedError(
      "delegated_keys.workload_manifest missing kid/alg/raw_pubkey_hex",
    );
  }
  return {
    delegatedKeys: {
      workloadManifest: {
        kid: wm["kid"] as string,
        alg: wm["alg"] as string,
        rawPubkeyHex: (wm["raw_pubkey_hex"] as string).toLowerCase(),
      },
    },
  };
}

function parseRfc3339(s: string): Date {
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) {
    throw new BundleMalformedError(`invalid RFC 3339 timestamp: ${s}`);
  }
  return d;
}

// ── v1.az-snp-vtpm envelope ────────────────────────────────────────────

export interface AzVTPMQuote {
  readonly messageB64: string;
  readonly signatureB64: string;
  readonly pcrsSha256Hex: readonly string[];
}

/** The JSON returned by `GET /attestation` on Azure SEV-SNP CVMs (v1.az-snp-vtpm). */
export interface EnvelopeAzVTPM {
  readonly schema: string;
  readonly workload: string;
  readonly hclReportB64: string;
  readonly tpmQuote: AzVTPMQuote;
  readonly vcekChainPem: string;
  readonly tlsSpkiSha256: string;
  readonly workloadIdentityTag: string;
  readonly workloadIdentityManifestJws: string;
  readonly trustBundleUrl: string;
  readonly issuedAt: string;
  readonly maxAgeSeconds: number;
  /** Optional convenience copy of the AK SPKI; unused by the verifier. */
  readonly akPubB64?: string;
}

export function parseEnvelopeAzVTPM(raw: unknown): EnvelopeAzVTPM {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new EnvelopeMalformedError("envelope is not a JSON object");
  }
  const r = raw as Record<string, unknown>;
  const tpmRaw = r["tpm_quote"];
  if (tpmRaw === null || typeof tpmRaw !== "object" || Array.isArray(tpmRaw)) {
    throw new EnvelopeMalformedError("tpm_quote: not a JSON object");
  }
  const t = tpmRaw as Record<string, unknown>;
  const pcrsRaw = t["pcrs_sha256_hex"];
  if (!Array.isArray(pcrsRaw)) {
    throw new EnvelopeMalformedError("tpm_quote.pcrs_sha256_hex: not an array");
  }
  let env: EnvelopeAzVTPM;
  try {
    const akPubB64Raw = r["ak_pub_b64"];
    env = {
      schema: asString(r["schema"], "schema"),
      workload: asString(r["workload"], "workload"),
      hclReportB64: asString(r["hcl_report_b64"], "hcl_report_b64"),
      tpmQuote: {
        messageB64: asString(t["message_b64"], "tpm_quote.message_b64"),
        signatureB64: asString(t["signature_b64"], "tpm_quote.signature_b64"),
        pcrsSha256Hex: pcrsRaw.map((x) => String(x).toLowerCase()),
      },
      vcekChainPem: asString(r["vcek_chain_pem"], "vcek_chain_pem"),
      tlsSpkiSha256: asString(
        r["tls_spki_sha256"],
        "tls_spki_sha256",
      ).toLowerCase(),
      workloadIdentityTag: asString(
        r["workload_identity_tag"],
        "workload_identity_tag",
      ).toLowerCase(),
      workloadIdentityManifestJws: asString(
        r["workload_identity_manifest_jws"],
        "workload_identity_manifest_jws",
      ),
      trustBundleUrl: asString(r["trust_bundle_url"], "trust_bundle_url"),
      issuedAt: asString(r["issued_at"], "issued_at"),
      maxAgeSeconds: asNumber(r["max_age_seconds"], "max_age_seconds"),
      ...(typeof akPubB64Raw === "string" ? { akPubB64: akPubB64Raw } : {}),
    };
  } catch (e) {
    if (e instanceof EnvelopeMalformedError) throw e;
    throw new EnvelopeMalformedError(`envelope: ${(e as Error).message}`);
  }
  if (env.schema !== ENVELOPE_SCHEMA_V1_AZ_VTPM) {
    throw new SchemaMismatchError(
      `envelope schema ${env.schema} != ${ENVELOPE_SCHEMA_V1_AZ_VTPM}`,
    );
  }
  return env;
}
