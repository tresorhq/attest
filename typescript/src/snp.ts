/**
 * SEV-SNP attestation report parsing and silicon-signed signature check.
 *
 * Mirrors `tresor-attest/python/src/tresor_attest/_snp.py` and
 * `tresor-attest/go/attest/snp.go`. The AMD SEV-SNP attestation report
 * (AMD Pub. 56860 §7.3) is a fixed-layout binary blob ending in an
 * ECDSA-P384 signature over its own first 0x2A0 bytes, made by the
 * platform's VCEK.
 */

import { createVerify, X509Certificate } from "node:crypto";

import { SNPParseError, SNPReportSignatureError } from "./errors.js";

const REPORT_DATA_OFFSET = 0x50;
const REPORT_DATA_SIZE = 64;
const MEASUREMENT_OFFSET = 0x90;
const MEASUREMENT_SIZE = 48;
const REPORTED_TCB_OFFSET = 0x180;
const SIGNATURE_OFFSET = 0x2a0;
/** AMD ECDSA-P384 layout: R then S, each 72 bytes little-endian, padded. */
const ECDSA_RS_SIZE = 72;

export interface ReportedTcb {
  readonly bootLoader: number;
  readonly tee: number;
  readonly snp: number;
  readonly microcode: number;
}

export function reportData(report: Uint8Array): Uint8Array {
  const end = REPORT_DATA_OFFSET + REPORT_DATA_SIZE;
  if (report.length < end) {
    throw new SNPParseError(
      `SNP report too short for REPORT_DATA: ${report.length} bytes (need ${end})`,
    );
  }
  return report.slice(REPORT_DATA_OFFSET, end);
}

export function measurement(report: Uint8Array): string {
  const end = MEASUREMENT_OFFSET + MEASUREMENT_SIZE;
  if (report.length < end) {
    throw new SNPParseError(
      `SNP report too short for MEASUREMENT: ${report.length} bytes (need ${end})`,
    );
  }
  return Buffer.from(report.slice(MEASUREMENT_OFFSET, end)).toString("hex");
}

export function reportedTcb(report: Uint8Array): ReportedTcb {
  const end = REPORTED_TCB_OFFSET + 8;
  if (report.length < end) {
    throw new SNPParseError(
      `SNP report too short for REPORTED_TCB: ${report.length} bytes (need ${end})`,
    );
  }
  const b = report.slice(REPORTED_TCB_OFFSET, end);
  return {
    bootLoader: b[0]!,
    tee: b[1]!,
    snp: b[6]!,
    microcode: b[7]!,
  };
}

/**
 * Verify the ECDSA-P384 signature embedded in an SNP report against
 * `vcekLeaf`'s public key. The signed message is `report[0:0x2A0]`.
 *
 * Throws SNPParseError if the report is too short, SNPReportSignatureError
 * on a verification failure or wrong key type.
 */
export function verifyReportSignature(
  report: Uint8Array,
  vcekLeaf: X509Certificate,
): void {
  if (report.length < SIGNATURE_OFFSET + 2 * ECDSA_RS_SIZE) {
    throw new SNPParseError(
      `SNP report too short for signature: ${report.length} bytes (need ${
        SIGNATURE_OFFSET + 2 * ECDSA_RS_SIZE
      })`,
    );
  }

  const pubKey = vcekLeaf.publicKey;
  const details = (
    pubKey as unknown as { asymmetricKeyDetails?: { namedCurve?: string } }
  ).asymmetricKeyDetails;
  if (
    pubKey.asymmetricKeyType !== "ec" ||
    details?.namedCurve !== "secp384r1"
  ) {
    throw new SNPReportSignatureError(
      `VCEK leaf is not an ECDSA-P384 key: type=${pubKey.asymmetricKeyType} curve=${details?.namedCurve}`,
    );
  }

  const rLe = report.slice(SIGNATURE_OFFSET, SIGNATURE_OFFSET + ECDSA_RS_SIZE);
  const sLe = report.slice(
    SIGNATURE_OFFSET + ECDSA_RS_SIZE,
    SIGNATURE_OFFSET + 2 * ECDSA_RS_SIZE,
  );
  const derSig = encodeDerEcdsaSig(reverseBytes(rLe), reverseBytes(sLe));

  const signed = report.slice(0, SIGNATURE_OFFSET);

  const verifier = createVerify("SHA384");
  verifier.update(signed);
  verifier.end();
  const ok = verifier.verify(pubKey, derSig);
  if (!ok) {
    throw new SNPReportSignatureError("SNP report signature did not verify");
  }
}

/** Test/build helper: produce the AMD-format signature region for a report. */
export function encodeReportSignature(
  reportBody: Uint8Array,
  r: bigint,
  s: bigint,
): Uint8Array {
  if (reportBody.length !== SIGNATURE_OFFSET) {
    throw new Error(
      `reportBody must be ${SIGNATURE_OFFSET} bytes, got ${reportBody.length}`,
    );
  }
  const sigRegion = new Uint8Array(512);
  const rBe = bigintToBytesBE(r, ECDSA_RS_SIZE);
  const sBe = bigintToBytesBE(s, ECDSA_RS_SIZE);
  sigRegion.set(reverseBytes(rBe), 0);
  sigRegion.set(reverseBytes(sBe), ECDSA_RS_SIZE);
  const out = new Uint8Array(reportBody.length + sigRegion.length);
  out.set(reportBody, 0);
  out.set(sigRegion, reportBody.length);
  return out;
}

function reverseBytes(b: Uint8Array): Uint8Array {
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) {
    out[i] = b[b.length - 1 - i]!;
  }
  return out;
}

function bigintToBytesBE(n: bigint, len: number): Uint8Array {
  const out = new Uint8Array(len);
  let x = n;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

/** DER-encode an ECDSA signature `(r, s)` as `SEQUENCE { INTEGER r, INTEGER s }`. */
function encodeDerEcdsaSig(rBE: Uint8Array, sBE: Uint8Array): Uint8Array {
  const rDer = derInteger(stripLeadingZeros(rBE));
  const sDer = derInteger(stripLeadingZeros(sBE));
  const body = Buffer.concat([rDer, sDer]);
  return Buffer.concat([Buffer.from([0x30]), encodeLength(body.length), body]);
}

function derInteger(bytes: Uint8Array): Buffer {
  // Prepend 0x00 if the high bit is set so it stays a positive integer.
  const needsPad = bytes.length > 0 && (bytes[0]! & 0x80) !== 0;
  const payload = needsPad
    ? Buffer.concat([Buffer.from([0x00]), Buffer.from(bytes)])
    : Buffer.from(bytes);
  return Buffer.concat([
    Buffer.from([0x02]),
    encodeLength(payload.length),
    payload,
  ]);
}

function stripLeadingZeros(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.slice(i);
}

function encodeLength(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
