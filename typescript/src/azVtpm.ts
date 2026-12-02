/**
 * Verifier for the `tresor.attestation/v1.az-snp-vtpm` envelope.
 *
 * Mirrors `attest/go/attest/VerifyAzVTPM` and
 * `attest (Python)/_az_vtpm.py`.
 */

import {
  createHash,
  createPublicKey,
  createVerify,
  type KeyObject,
  X509Certificate,
} from "node:crypto";

import { verifyBundle } from "./bundle.js";
import { ENVELOPE_SCHEMA_V1_AZ_VTPM, type EnvelopeAzVTPM } from "./envelope.js";
import {
  AKBindingMismatchError,
  AMDRootMissingError,
  EnvelopeMalformedError,
  HCLReportMalformedError,
  IdentityTagNotAllowedError,
  MeasurementNotAllowedError,
  RuntimeDataMalformedError,
  SchemaMismatchError,
  SPKIMismatchError,
  TCBBelowFloorError,
  TPMQuoteMalformedError,
  TPMQuotePCRDigestMismatchError,
  TPMQuotePCRPolicyMismatchError,
  TPMQuoteQualifyingDataMismatchError,
  TPMQuoteSignatureInvalidError,
  VCEKChainInvalidError,
  WorkloadManifestMalformedError,
} from "./errors.js";
import { verifyWorkloadManifest } from "./manifest.js";
import {
  measurement as snpMeasurement,
  reportData as snpReportData,
  reportedTcb as snpReportedTcb,
  verifyReportSignature,
} from "./snp.js";
import type { VerifiedTuple, VerifyOptions } from "./verify.js";

const HCL_HEADER_SIZE = 32;
const HCL_SNP_SIZE = 1184;
const HCL_VAR_HEADER_SIZE = 12;
const HCL_INNER_TLV_HEADER_SIZE = 8;
const TPM_GENERATED = 0xff544347;
const TPM_ST_ATTEST_QUOTE = 0x8018;
const TPM_ALG_SHA256 = 0x000b;

export function verifyAzVTPM(
  envelope: EnvelopeAzVTPM,
  bundleJws: string,
  releaseRootPubKey: KeyObject,
  liveTlsSpki: Uint8Array,
  opts: VerifyOptions = {},
): VerifiedTuple {
  if (envelope.schema !== ENVELOPE_SCHEMA_V1_AZ_VTPM) {
    throw new SchemaMismatchError(
      `envelope schema ${envelope.schema} != ${ENVELOPE_SCHEMA_V1_AZ_VTPM}`,
    );
  }
  const now = opts.now ?? new Date();
  const bundle = verifyBundle(bundleJws, releaseRootPubKey, { now });

  // 1. HCL → (snp_report, runtime_data).
  let hcl: Buffer;
  try {
    hcl = Buffer.from(envelope.hclReportB64, "base64");
  } catch (e) {
    throw new HCLReportMalformedError(
      `hcl_report_b64: ${(e as Error).message}`,
    );
  }
  const { snpReport, runtimeData } = splitHCLReport(hcl);

  const measurementHex = snpMeasurement(snpReport);
  const rd = snpReportData(snpReport);
  const tcb = snpReportedTcb(snpReport);

  // 2. VCEK chain + SNP report signature.
  if (!opts.skipChainVerify) {
    if (bundle.amdRootCaPem.trim().length === 0) {
      throw new AMDRootMissingError("trust bundle has empty amd_root_ca_pem");
    }
    const chain = loadChain(envelope.vcekChainPem, "vcek_chain_pem");
    if (chain.length === 0) {
      throw new VCEKChainInvalidError(
        "envelope vcek_chain_pem contains no certificates",
      );
    }
    const roots = loadChain(bundle.amdRootCaPem, "amd_root_ca_pem");
    if (roots.length === 0) {
      throw new AMDRootMissingError("amd_root_ca_pem contains no certificates");
    }
    const leaf = pickLeaf(chain);
    verifyChain(leaf, chain, roots);
    verifyReportSignature(snpReport, leaf);
  }

  // 3. Extract AK from runtime_data JWK.
  const akPub = extractAKFromRuntimeData(runtimeData);

  // 4. AK ↔ SNP binding.
  const rdHash = createHash("sha256").update(runtimeData).digest();
  if (!constantTimeEqual(rd.subarray(0, 32), rdHash)) {
    throw new AKBindingMismatchError(
      `SNP REPORT_DATA[0:32]=${Buffer.from(rd.subarray(0, 32)).toString("hex")} != sha256(runtime_data)=${rdHash.toString("hex")}`,
    );
  }

  // 5. Decode TPMS_ATTEST and check qualifyingData binding.
  let quoteMsg: Buffer;
  try {
    quoteMsg = Buffer.from(envelope.tpmQuote.messageB64, "base64");
  } catch (e) {
    throw new TPMQuoteMalformedError(`message_b64: ${(e as Error).message}`);
  }
  const quote = parseTPMSAttest(quoteMsg);

  let spkiBytes: Buffer;
  let tagBytes: Buffer;
  try {
    spkiBytes = Buffer.from(envelope.tlsSpkiSha256, "hex");
    tagBytes = Buffer.from(envelope.workloadIdentityTag, "hex");
  } catch (e) {
    throw new EnvelopeMalformedError(
      `tls_spki_sha256 / workload_identity_tag hex: ${(e as Error).message}`,
    );
  }
  if (spkiBytes.length !== 32 || tagBytes.length !== 32) {
    throw new EnvelopeMalformedError(
      "tls_spki_sha256 and workload_identity_tag must each be 32 bytes hex",
    );
  }
  const expectedQD = createHash("sha256")
    .update(spkiBytes)
    .update(tagBytes)
    .digest();
  if (!constantTimeEqual(quote.extraData, expectedQD)) {
    throw new TPMQuoteQualifyingDataMismatchError(
      `quote.extraData=${quote.extraData.toString("hex")} expected=${expectedQD.toString("hex")}`,
    );
  }

  // 6. PCR digest binding.
  const pcrsConcat = Buffer.concat(
    envelope.tpmQuote.pcrsSha256Hex.map((p, i) => {
      try {
        return Buffer.from(p, "hex");
      } catch (e) {
        throw new TPMQuotePCRDigestMismatchError(
          `pcr[${i}] hex: ${(e as Error).message}`,
        );
      }
    }),
  );
  const pcrDigest = createHash("sha256").update(pcrsConcat).digest();
  if (!constantTimeEqual(pcrDigest, quote.pcrDigest)) {
    throw new TPMQuotePCRDigestMismatchError(
      `tpm=${quote.pcrDigest.toString("hex")} sha256(pcrs)=${pcrDigest.toString("hex")}`,
    );
  }

  // 7. RSA-SSA SHA-256 over TPMS_ATTEST under AK.
  let quoteSig: Buffer;
  try {
    quoteSig = Buffer.from(envelope.tpmQuote.signatureB64, "base64");
  } catch (e) {
    throw new TPMQuoteMalformedError(`signature_b64: ${(e as Error).message}`);
  }
  const v = createVerify("RSA-SHA256");
  v.update(quoteMsg);
  v.end();
  if (!v.verify(akPub, quoteSig)) {
    throw new TPMQuoteSignatureInvalidError(
      "TPMS_ATTEST signature does not verify under AK",
    );
  }

  // 8. Allowlists / TCB / manifest / live SPKI.
  if (!bundle.allowedHwMeasurements.includes(measurementHex)) {
    throw new MeasurementNotAllowedError(
      `SNP MEASUREMENT ${measurementHex} not in trust bundle allowlist (${bundle.allowedHwMeasurements.length} entries)`,
    );
  }
  if (
    !bundle.allowedWorkloadIdentityTags.includes(envelope.workloadIdentityTag)
  ) {
    throw new IdentityTagNotAllowedError(
      `workload_identity_tag ${envelope.workloadIdentityTag} not in trust bundle allowlist (${bundle.allowedWorkloadIdentityTags.length} entries)`,
    );
  }
  if (
    tcb.bootLoader < bundle.minTcb.bootLoader ||
    tcb.snp < bundle.minTcb.snp ||
    tcb.microcode < bundle.minTcb.microcode
  ) {
    throw new TCBBelowFloorError(
      `REPORTED_TCB(boot_loader=${tcb.bootLoader}, snp=${tcb.snp}, microcode=${tcb.microcode}) below min_tcb`,
    );
  }
  // The quote proves which PCR values the vTPM holds, not that they are
  // acceptable: that is the bundle's decision, so it must approve them.
  const policy = Object.entries(bundle.allowedVtpmPcrs ?? {});
  if (policy.length === 0) {
    throw new TPMQuotePCRPolicyMismatchError(
      "trust bundle carries no allowed_vtpm_pcrs to approve the quoted PCRs",
    );
  }
  const quoted = envelope.tpmQuote.pcrsSha256Hex;
  if (
    quote.pcrIndices.length !== quoted.length ||
    policy.length !== quoted.length ||
    quote.pcrIndices.some(
      (index, i) =>
        !bundle.allowedVtpmPcrs?.[index]?.includes(quoted[i]!.toLowerCase()),
    )
  ) {
    throw new TPMQuotePCRPolicyMismatchError(
      "signed PCR selection/values are not approved by allowed_vtpm_pcrs",
    );
  }
  let manifestKey = releaseRootPubKey;
  const dk = bundle.delegatedKeys?.workloadManifest;
  if (dk !== undefined) {
    if (dk.alg && dk.alg !== "EdDSA") {
      throw new WorkloadManifestMalformedError(
        `delegated workload_manifest alg=${JSON.stringify(dk.alg)} (only EdDSA supported)`,
      );
    }
    let raw: Buffer;
    try {
      raw = Buffer.from(dk.rawPubkeyHex, "hex");
    } catch (e) {
      throw new WorkloadManifestMalformedError(
        `delegated workload_manifest raw_pubkey_hex: ${(e as Error).message}`,
      );
    }
    if (raw.length !== 32) {
      throw new WorkloadManifestMalformedError(
        `delegated workload_manifest raw_pubkey_hex wrong size: ${raw.length}`,
      );
    }
    const spki = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      raw,
    ]);
    manifestKey = createPublicKey({ key: spki, format: "der", type: "spki" });
  }

  const workloadManifest = verifyWorkloadManifest(
    envelope.workloadIdentityManifestJws,
    envelope.workloadIdentityTag,
    envelope.workload,
    manifestKey,
  );

  if (!constantTimeEqual(liveTlsSpki, spkiBytes)) {
    throw new SPKIMismatchError(
      "live TLS SubjectPublicKeyInfo SHA-256 does not match envelope.tls_spki_sha256",
    );
  }

  return {
    tlsSpkiSha256: envelope.tlsSpkiSha256,
    measurement: measurementHex,
    workloadIdentityTag: envelope.workloadIdentityTag,
    bundleVersion: bundle.version,
    bundleValidUntil: bundle.validUntil,
    workloadManifest,
  };
}

export function splitHCLReport(hcl: Uint8Array): {
  snpReport: Buffer;
  runtimeData: Buffer;
} {
  // Real on-wire HCL layout:
  //   [0:32]      header (HCLA + version/size/report_type/reserved)
  //   [32:1216]   SNP attestation report (1184 B)
  //   [1216:1228] OuterVarHeader (data_size, version, type)
  //   [1228:...]  TLV entries: { entry_type:u32, entry_size:u32, body }
  const minSize =
    HCL_HEADER_SIZE +
    HCL_SNP_SIZE +
    HCL_VAR_HEADER_SIZE +
    HCL_INNER_TLV_HEADER_SIZE;
  if (hcl.length < minSize) {
    throw new HCLReportMalformedError(`too short (${hcl.length} bytes)`);
  }
  const buf = Buffer.from(hcl.buffer, hcl.byteOffset, hcl.byteLength);
  if (buf.subarray(0, 4).toString("ascii") !== "HCLA") {
    throw new HCLReportMalformedError(
      `magic=${buf.subarray(0, 4).toString("hex")} want HCLA`,
    );
  }
  const reportType = buf.readUInt32LE(12);
  if (reportType !== 2) {
    throw new HCLReportMalformedError(`report_type=${reportType} want 2 (SNP)`);
  }
  const snpReport = Buffer.from(
    buf.subarray(HCL_HEADER_SIZE, HCL_HEADER_SIZE + HCL_SNP_SIZE),
  );
  const varOff = HCL_HEADER_SIZE + HCL_SNP_SIZE;
  const outerSize = buf.readUInt32LE(varOff);
  if (
    outerSize < HCL_INNER_TLV_HEADER_SIZE ||
    outerSize > buf.length - varOff - HCL_VAR_HEADER_SIZE
  ) {
    throw new HCLReportMalformedError(`bad outer var-data size ${outerSize}`);
  }
  const payloadStart = varOff + HCL_VAR_HEADER_SIZE;
  const payload = buf.subarray(payloadStart, payloadStart + outerSize);
  let off = 0;
  while (off + HCL_INNER_TLV_HEADER_SIZE <= payload.length) {
    const entrySize = payload.readUInt32LE(off + 4);
    const bodyStart = off + HCL_INNER_TLV_HEADER_SIZE;
    const bodyEnd = bodyStart + entrySize;
    if (entrySize === 0 || bodyEnd > payload.length) {
      throw new HCLReportMalformedError(
        `bad TLV entry_size=${entrySize} at off=${off} (payload=${payload.length})`,
      );
    }
    const body = payload.subarray(bodyStart, bodyEnd);
    if (body.length > 0 && body[0] === 0x7b /* '{' */) {
      return { snpReport, runtimeData: Buffer.from(body) };
    }
    off = bodyEnd;
  }
  throw new HCLReportMalformedError("no JSON runtime_data TLV entry found");
}

export function extractAKFromRuntimeData(runtimeData: Uint8Array): KeyObject {
  let doc: unknown;
  try {
    doc = JSON.parse(Buffer.from(runtimeData).toString("utf-8"));
  } catch (e) {
    throw new RuntimeDataMalformedError(`json: ${(e as Error).message}`);
  }
  if (
    typeof doc !== "object" ||
    doc === null ||
    !Array.isArray((doc as { keys?: unknown }).keys)
  ) {
    throw new RuntimeDataMalformedError("missing 'keys' array");
  }
  const keys = (doc as { keys: unknown[] }).keys;
  for (const k of keys) {
    if (typeof k !== "object" || k === null) continue;
    const jwk = k as Record<string, unknown>;
    if (jwk.kid !== "HCLAkPub" || jwk.kty !== "RSA") continue;
    if (typeof jwk.n !== "string" || typeof jwk.e !== "string") {
      throw new RuntimeDataMalformedError("AK n/e missing or non-string");
    }
    try {
      // Node accepts JWK directly via createPublicKey.
      return createPublicKey({
        key: { kty: "RSA", n: jwk.n, e: jwk.e },
        format: "jwk",
      });
    } catch (e) {
      throw new RuntimeDataMalformedError(
        `AK JWK parse: ${(e as Error).message}`,
      );
    }
  }
  throw new RuntimeDataMalformedError("no AK with kid=HCLAkPub");
}

export interface TPMSAttest {
  readonly extraData: Buffer;
  readonly pcrDigest: Buffer;
  /** Signed PCR selection, ascending. */
  readonly pcrIndices: readonly number[];
}

export function parseTPMSAttest(buf: Uint8Array): TPMSAttest {
  const r = new BERead(Buffer.from(buf));
  try {
    const magic = r.u32();
    if (magic !== TPM_GENERATED) {
      throw new TPMQuoteMalformedError(
        `bad magic 0x${magic.toString(16)} (want 0x${TPM_GENERATED.toString(16)})`,
      );
    }
    const typ = r.u16();
    if (typ !== TPM_ST_ATTEST_QUOTE) {
      throw new TPMQuoteMalformedError(
        `type 0x${typ.toString(16)} (want 0x${TPM_ST_ATTEST_QUOTE.toString(16)} TPM_ST_ATTEST_QUOTE)`,
      );
    }
    r.tpm2b(); // qualifiedSigner
    const extraData = r.tpm2b();
    r.skip(17); // clockInfo
    r.u64(); // firmwareVersion
    if (r.u32() !== 1 || r.u16() !== TPM_ALG_SHA256 || r.u8() !== 3) {
      throw new TPMQuoteMalformedError(
        "expected one SHA-256 PCR bank with 24-bit selection",
      );
    }
    const mask = [r.u8(), r.u8(), r.u8()];
    const pcrIndices: number[] = [];
    for (let i = 0; i < 24; i++) {
      if (mask[i >> 3]! & (1 << (i % 8))) pcrIndices.push(i);
    }
    const pcrDigest = r.tpm2b();
    return { extraData, pcrDigest, pcrIndices };
  } catch (e) {
    if (e instanceof TPMQuoteMalformedError) throw e;
    throw new TPMQuoteMalformedError((e as Error).message);
  }
}

class BERead {
  private pos = 0;

  constructor(private readonly buf: Buffer) {}

  private need(n: number, what: string): void {
    if (this.pos + n > this.buf.length) {
      throw new TPMQuoteMalformedError(
        `short read ${what} (need ${n}, have ${this.buf.length - this.pos})`,
      );
    }
  }

  u8(): number {
    this.need(1, "u8");
    return this.buf.readUInt8(this.pos++);
  }

  u16(): number {
    this.need(2, "u16");
    const v = this.buf.readUInt16BE(this.pos);
    this.pos += 2;
    return v;
  }

  u32(): number {
    this.need(4, "u32");
    const v = this.buf.readUInt32BE(this.pos);
    this.pos += 4;
    return v;
  }

  u64(): bigint {
    this.need(8, "u64");
    const v = this.buf.readBigUInt64BE(this.pos);
    this.pos += 8;
    return v;
  }

  skip(n: number): void {
    this.need(n, "skip");
    this.pos += n;
  }

  tpm2b(): Buffer {
    const size = this.u16();
    this.need(size, "tpm2b");
    const out = Buffer.from(this.buf.subarray(this.pos, this.pos + size));
    this.pos += size;
    return out;
  }
}

function loadChain(pem: string, fieldName: string): X509Certificate[] {
  const re = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;
  const blocks = pem.match(re) ?? [];
  if (blocks.length === 0) return [];
  try {
    return blocks.map((b) => new X509Certificate(b));
  } catch (e) {
    throw new VCEKChainInvalidError(
      `${fieldName} not parseable: ${(e as Error).message}`,
    );
  }
}

function pickLeaf(chain: X509Certificate[]): X509Certificate {
  for (const cert of chain) {
    if (cert.ca === false) return cert;
  }
  return chain[0]!;
}

function verifyChain(
  leaf: X509Certificate,
  chain: X509Certificate[],
  roots: X509Certificate[],
): void {
  const bySubject = new Map<string, X509Certificate>();
  for (const c of chain) bySubject.set(c.subject, c);
  for (const r of roots) bySubject.set(r.subject, r);

  let current: X509Certificate = leaf;
  const seen = new Set<string>();
  for (let depth = 0; depth < 8; depth++) {
    if (current.issuer === current.subject) {
      if (!roots.some((r) => r.subject === current.subject)) {
        throw new VCEKChainInvalidError(
          "chain reached a self-signed cert that is not the pinned AMD root",
        );
      }
      return;
    }
    const issuer = bySubject.get(current.issuer);
    if (!issuer) {
      throw new VCEKChainInvalidError(
        "chain incomplete: issuer cert not found",
      );
    }
    if (!current.checkIssued(issuer) || !current.verify(issuer.publicKey)) {
      throw new VCEKChainInvalidError(
        `chain link ${current.subject} -> ${issuer.subject} did not verify`,
      );
    }
    if (seen.has(current.subject)) {
      throw new VCEKChainInvalidError("chain contains a cycle");
    }
    seen.add(current.subject);
    current = issuer;
  }
  throw new VCEKChainInvalidError(
    "chain depth exceeded 8 — refusing to continue",
  );
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}
