/**
 * Pure-function implementation of the spec §9.2 verifier.
 *
 * Mirrors `attest (Python)/_verify.py` and
 * `attest/go/attest/Verify`. Takes pre-fetched bytes, returns a
 * VerifiedTuple or throws an AttestationError subclass. No I/O happens
 * here; the network code lives in `./fetch.ts`.
 */

import {
  createHash,
  createPublicKey,
  type KeyObject,
  X509Certificate,
} from "node:crypto";

import { verifyBundle } from "./bundle.js";
import type { Envelope, WorkloadManifest } from "./envelope.js";
import {
  AMDRootMissingError,
  EnvelopeMalformedError,
  IdentityTagNotAllowedError,
  MeasurementNotAllowedError,
  ReportDataMismatchError,
  SNPParseError,
  SPKIMismatchError,
  TCBBelowFloorError,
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

export interface VerifiedTuple {
  readonly tlsSpkiSha256: string;
  readonly measurement: string;
  readonly workloadIdentityTag: string;
  readonly bundleVersion: number;
  readonly bundleValidUntil: Date;
  readonly workloadManifest: WorkloadManifest;
}

export interface VerifyOptions {
  readonly now?: Date;
  /** Test-only: skip AMD VCEK chain + report signature checks. */
  readonly skipChainVerify?: boolean;
}

export function verify(
  envelope: Envelope,
  bundleJws: string,
  releaseRootPubKey: KeyObject,
  liveTlsSpki: Uint8Array,
  opts: VerifyOptions = {},
): VerifiedTuple {
  const now = opts.now ?? new Date();

  // Step 1: verify trust bundle JWS, freshness, schema.
  const bundle = verifyBundle(bundleJws, releaseRootPubKey, { now });

  // Step 2: parse SNP report.
  let snpReport: Buffer;
  try {
    snpReport = Buffer.from(envelope.snpReportB64, "base64");
  } catch (e) {
    throw new SNPParseError(`snp_report_b64: ${(e as Error).message}`);
  }
  const measurementHex = snpMeasurement(snpReport);
  const rd = snpReportData(snpReport);
  const tcb = snpReportedTcb(snpReport);

  // Step 3: VCEK chain + SNP report signature against AMD silicon.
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

  // Step 4: measurement allowlist.
  if (!bundle.allowedHwMeasurements.includes(measurementHex)) {
    throw new MeasurementNotAllowedError(
      `SNP MEASUREMENT ${measurementHex} not in trust bundle allowlist (${bundle.allowedHwMeasurements.length} entries)`,
    );
  }

  // Step 5: identity tag allowlist.
  if (
    !bundle.allowedWorkloadIdentityTags.includes(envelope.workloadIdentityTag)
  ) {
    throw new IdentityTagNotAllowedError(
      `workload_identity_tag ${envelope.workloadIdentityTag} not in trust bundle allowlist (${bundle.allowedWorkloadIdentityTags.length} entries)`,
    );
  }

  // Step 5b (spec §6 step 7 / 7a / 7b): workload identity manifest.
  // Verify the in-image manifest JWS under the delegated workload-
  // manifest key (spec §10) when the bundle advertises one; otherwise
  // fall back to the release-root key for back-compat with bundles
  // signed before the two-tier model (pre-2026-05).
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
    // Wrap raw Ed25519 pubkey in SPKI DER so node:crypto can ingest it.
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

  // Step 6: TCB floor.
  if (
    tcb.bootLoader < bundle.minTcb.bootLoader ||
    tcb.snp < bundle.minTcb.snp ||
    tcb.microcode < bundle.minTcb.microcode
  ) {
    throw new TCBBelowFloorError(
      `REPORTED_TCB(boot_loader=${tcb.bootLoader}, snp=${tcb.snp}, microcode=${tcb.microcode}) below min_tcb`,
    );
  }

  // Step 7: REPORT_DATA binding = SHA-256(spki || tag).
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
      `tls_spki_sha256 and workload_identity_tag must each be 32 bytes hex`,
    );
  }
  const expected = createHash("sha256")
    .update(spkiBytes)
    .update(tagBytes)
    .digest();
  if (!constantTimeEqual(rd.slice(0, 32), expected)) {
    throw new ReportDataMismatchError(
      "SNP REPORT_DATA[0:32] != SHA-256(tls_spki_sha256 || workload_identity_tag)",
    );
  }

  // Step 8: live TLS SPKI matches envelope claim.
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

function loadChain(pem: string, fieldName: string): X509Certificate[] {
  // Split PEM into individual cert blocks.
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
      // Self-signed; must be one of the pinned roots.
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
