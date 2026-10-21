import {
  AKBindingMismatchError,
  EnvelopeMalformedError,
  HCLReportMalformedError,
  RuntimeDataMalformedError,
  TPMQuoteMalformedError,
  TPMQuotePCRDigestMismatchError,
  TPMQuoteQualifyingDataMismatchError,
  TPMQuoteSignatureInvalidError,
} from "../errors.js";
import { b64urlDecode } from "./b64url.js";
import { equalBytes, sha256 } from "./silicon.js";

export function splitHcl(hcl: Uint8Array): {
  report: Uint8Array;
  runtime: Uint8Array;
} {
  if (hcl.length < 1236)
    throw new HCLReportMalformedError("HCL report too short");
  const view = new DataView(hcl.buffer, hcl.byteOffset, hcl.byteLength);
  if (
    new TextDecoder().decode(hcl.slice(0, 4)) !== "HCLA" ||
    view.getUint32(12, true) !== 2
  ) {
    throw new HCLReportMalformedError(
      "expected HCLA header with SNP report_type=2",
    );
  }
  const size = view.getUint32(1216, true);
  if (size < 8 || size > hcl.length - 1228) {
    throw new HCLReportMalformedError("invalid HCL variable-data size");
  }
  const end = 1228 + size;
  let pos = 1228;
  while (pos < end) {
    if (pos + 8 > end) break; // trailing pad shorter than a TLV header
    const entrySize = view.getUint32(pos + 4, true);
    // Azure pads the variable-data region with zeros up to the declared size, so a
    // zero length is the end of the entries rather than a malformed header. A real
    // entry has a body, and the JSON runtime-data body is the one this returns.
    if (entrySize === 0) break;
    if (pos + 8 + entrySize > end)
      throw new HCLReportMalformedError("invalid HCL TLV size");
    const body = hcl.slice(pos + 8, pos + 8 + entrySize);
    if (body[0] === 0x7b) return { report: hcl.slice(32, 1216), runtime: body };
    pos += 8 + entrySize;
  }
  throw new HCLReportMalformedError("expected one JSON runtime-data entry");
}

export async function runtimeAk(
  runtime: Uint8Array,
  claimedSpki: Uint8Array,
): Promise<CryptoKey> {
  try {
    const doc: unknown = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(runtime),
    );
    if (
      !doc ||
      typeof doc !== "object" ||
      !("keys" in doc) ||
      !Array.isArray(doc.keys)
    ) {
      throw new RuntimeDataMalformedError("runtime data missing keys array");
    }
    const keys = doc.keys.filter(
      (k: unknown) =>
        k !== null &&
        typeof k === "object" &&
        "kid" in k &&
        k.kid === "HCLAkPub",
    );
    if (keys.length !== 1)
      throw new RuntimeDataMalformedError("expected exactly one HCLAkPub");
    const jwk = keys[0] as Record<string, unknown>;
    if (
      jwk.kty !== "RSA" ||
      typeof jwk.n !== "string" ||
      typeof jwk.e !== "string"
    ) {
      throw new RuntimeDataMalformedError("AK must be an RSA JWK with n/e");
    }
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      true,
      ["verify"],
    );
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", key));
    if (!equalBytes(spki, claimedSpki))
      throw new AKBindingMismatchError(
        "ak_pub_b64 differs from SNP-bound runtime AK",
      );
    return key;
  } catch (error) {
    if (
      error instanceof RuntimeDataMalformedError ||
      error instanceof AKBindingMismatchError
    )
      throw error;
    throw new RuntimeDataMalformedError(
      `AK import failed: ${(error as Error).message}`,
    );
  }
}

class Reader {
  private pos = 0;
  constructor(private readonly bytes: Uint8Array) {}
  take(length: number): Uint8Array {
    if (this.pos + length > this.bytes.length)
      throw new TPMQuoteMalformedError("truncated TPMS_ATTEST");
    const result = this.bytes.slice(this.pos, this.pos + length);
    this.pos += length;
    return result;
  }
  uint(length: 1 | 2 | 4): number {
    const bytes = this.take(length);
    let result = 0;
    for (const byte of bytes) result = result * 256 + byte;
    return result;
  }
  tpm2b(): Uint8Array {
    return this.take(this.uint(2));
  }
  finish(): void {
    if (this.pos !== this.bytes.length)
      throw new TPMQuoteMalformedError("trailing TPMS_ATTEST bytes");
  }
}

export async function verifyQuote(
  message: Uint8Array,
  signature: Uint8Array,
  pcrs: readonly Uint8Array[],
  key: CryptoKey,
  expected: Uint8Array,
): Promise<readonly number[]> {
  const r = new Reader(message);
  if (r.uint(4) !== 0xff544347 || r.uint(2) !== 0x8018) {
    throw new TPMQuoteMalformedError(
      "expected TPM_GENERATED / TPM_ST_ATTEST_QUOTE",
    );
  }
  r.tpm2b();
  const extraData = r.tpm2b();
  r.take(25); // clockInfo + firmwareVersion
  if (r.uint(4) !== 1 || r.uint(2) !== 0x000b || r.uint(1) !== 3) {
    throw new TPMQuoteMalformedError(
      "expected one SHA-256 PCR bank with 24-bit selection",
    );
  }
  const mask = r.take(3);
  const indices: number[] = [];
  for (let i = 0; i < 24; i++)
    if (mask[i >> 3]! & (1 << (i % 8))) indices.push(i);
  const digest = r.tpm2b();
  r.finish();
  if (
    !indices.length ||
    indices.length !== pcrs.length ||
    pcrs.some((pcr) => pcr.length !== 32)
  ) {
    throw new TPMQuotePCRDigestMismatchError(
      "PCR values do not match the signed selection",
    );
  }
  // The challenge is 64 bytes, but TPM2B_DATA is capped by the implementation's
  // MAX_DIGEST_BUFFER, which is below 64 on some vTPMs (Azure's rejects 64 with
  // TPM_RC_SIZE while accepting 48). A quote may therefore commit to the
  // challenge's SHA-256 instead of the challenge itself: still challenge-derived,
  // still unforgeable without the challenge, and the PCR digest and the
  // signature cover it either way. Any other length is refused, so the weaker
  // form cannot be used to smuggle an unrelated 32-byte extraData.
  const hashed = extraData.length === 32 && equalBytes(extraData, await sha256(expected));
  if (!hashed && !equalBytes(extraData, expected)) {
    throw new TPMQuoteQualifyingDataMismatchError(
      extraData.length === 32
        ? "signed quote extraData is neither the 64-byte challenge nor its SHA-256"
        : "signed quote extraData differs from expected 64-byte challenge",
    );
  }
  const concat = new Uint8Array(pcrs.length * 32);
  pcrs.forEach((pcr, i) => concat.set(pcr, i * 32));
  if (!equalBytes(digest, await sha256(concat))) {
    throw new TPMQuotePCRDigestMismatchError(
      "signed PCR digest differs from supplied PCR values",
    );
  }
  let valid: boolean;
  try {
    valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      key,
      new Uint8Array(signature),
      new Uint8Array(message),
    );
  } catch (error) {
    throw new TPMQuoteSignatureInvalidError(
      `TPM signature verification failed: ${(error as Error).message}`,
    );
  }
  if (!valid)
    throw new TPMQuoteSignatureInvalidError(
      "TPMS_ATTEST signature did not verify under runtime AK",
    );
  return indices;
}

export function decodeBase64(value: string, field: string): Uint8Array {
  if (
    !value ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      value,
    )
  ) {
    throw new EnvelopeMalformedError(`${field}: invalid standard base64`);
  }
  return b64urlDecode(value);
}
