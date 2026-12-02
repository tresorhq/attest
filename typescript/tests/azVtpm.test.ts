/**
 * Tests for the v1.az-snp-vtpm verifier.
 *
 * Mirrors `attest/python/tests/test_az_vtpm.py`.
 */

import {
  createHash,
  createSign,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  AKBindingMismatchError,
  HCLReportMalformedError,
  parseEnvelopeAzVTPM,
  RuntimeDataMalformedError,
  TPMQuoteMalformedError,
  TPMQuotePCRDigestMismatchError,
  TPMQuotePCRPolicyMismatchError,
  TPMQuoteSignatureInvalidError,
  TPMQuoteQualifyingDataMismatchError,
  verifyAzVTPM,
  verifyEnvelopeJson,
} from "../src/index.js";
import {
  extractAKFromRuntimeData,
  parseTPMSAttest,
  splitHCLReport,
} from "../src/azVtpm.js";
import { encodeReportSignature } from "../src/snp.js";

import {
  AZ_PCR_POLICY,
  buildBundle,
  buildChain,
  buildManifest,
  MEASUREMENT_HEX,
  SPKI_HEX,
  TRUST_BUNDLE_URL,
  WORKLOAD,
  type SyntheticChain,
} from "./fixtures.js";

// ── Helpers ──────────────────────────────────────────────────────────

function b64u(b: Buffer): string {
  return b
    .toString("base64")
    .replace(/=+$/, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function toRfc3339Z(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

function decodeDerEcdsaSig(der: Buffer): { r: bigint; s: bigint } {
  if (der[0] !== 0x30) throw new Error("not DER SEQUENCE");
  let i = 2;
  if (der[1]! & 0x80) i = 2 + (der[1]! & 0x7f);
  if (der[i] !== 0x02) throw new Error("expected INTEGER");
  const rLen = der[i + 1]!;
  const r = bytesToBigint(der.subarray(i + 2, i + 2 + rLen));
  i = i + 2 + rLen;
  if (der[i] !== 0x02) throw new Error("expected INTEGER");
  const sLen = der[i + 1]!;
  const s = bytesToBigint(der.subarray(i + 2, i + 2 + sLen));
  return { r, s };
}

function bytesToBigint(b: Buffer): bigint {
  let n = 0n;
  for (const byte of b) n = (n << 8n) | BigInt(byte);
  return n;
}

function buildSnpBodyWithRd32(
  chain: SyntheticChain,
  rd32: Uint8Array,
  measurementHex = MEASUREMENT_HEX,
): Uint8Array {
  const body = Buffer.alloc(0x2a0);
  Buffer.from(measurementHex, "hex").copy(body, 0x90);
  const rd64 = Buffer.alloc(64);
  Buffer.from(rd32).copy(rd64, 0);
  rd64.copy(body, 0x50);
  body[0x180] = 1;
  body[0x181] = 0;
  body[0x186] = 5;
  body[0x187] = 100;
  const signer = createSign("SHA384");
  signer.update(body);
  signer.end();
  const der = signer.sign(chain.leafPrivateKey);
  const { r, s } = decodeDerEcdsaSig(der);
  return encodeReportSignature(body, r, s);
}

function buildRuntimeData(akPub: KeyObject): Buffer {
  const jwk = akPub.export({ format: "jwk" }) as { n: string; e: string };
  const doc = {
    keys: [{ kty: "RSA", kid: "HCLAkPub", e: jwk.e, n: jwk.n }],
  };
  return Buffer.from(JSON.stringify(doc), "utf-8");
}

function buildHclReport(
  snpReport: Uint8Array,
  runtimeData: Uint8Array,
): Buffer {
  // outer header (32) + SNP (1184) + outer var-header (12) + inner TLV header (8) + body
  const innerTlvSize = 8 + runtimeData.length;
  const out = Buffer.alloc(32 + 1184 + 12 + innerTlvSize);
  out.write("HCLA", 0, 4, "ascii");
  out.writeUInt32LE(1, 4);
  out.writeUInt32LE(out.length, 8);
  out.writeUInt32LE(2, 12);
  Buffer.from(snpReport).copy(out, 32);
  const varOff = 32 + 1184;
  out.writeUInt32LE(innerTlvSize, varOff); // outer data_size
  out.writeUInt32LE(1, varOff + 4); // outer version
  out.writeUInt32LE(2, varOff + 8); // outer type
  const innerOff = varOff + 12;
  out.writeUInt32LE(1, innerOff); // inner entry_type
  out.writeUInt32LE(runtimeData.length, innerOff + 4); // inner entry_size
  Buffer.from(runtimeData).copy(out, innerOff + 8);
  return out;
}

function tpm2b(b: Buffer): Buffer {
  const out = Buffer.alloc(2 + b.length);
  out.writeUInt16BE(b.length, 0);
  b.copy(out, 2);
  return out;
}

function buildTpmsAttest(extraData: Buffer, pcrDigest: Buffer): Buffer {
  const magic = Buffer.alloc(4);
  magic.writeUInt32BE(0xff544347, 0);
  const typ = Buffer.alloc(2);
  typ.writeUInt16BE(0x8018, 0);
  const clockInfo = Buffer.alloc(17);
  const fwVer = Buffer.alloc(8);
  const count = Buffer.alloc(4);
  count.writeUInt32BE(1, 0);
  const hashAlg = Buffer.alloc(2);
  hashAlg.writeUInt16BE(0x000b, 0);
  const sizeOfSelect = Buffer.from([3]);
  const mask = Buffer.from([0x07, 0x00, 0x00]);
  return Buffer.concat([
    magic,
    typ,
    tpm2b(Buffer.alloc(0)), // qualifiedSigner
    tpm2b(extraData),
    clockInfo,
    fwVer,
    count,
    hashAlg,
    sizeOfSelect,
    mask,
    tpm2b(pcrDigest),
  ]);
}

interface AzScenario {
  envelopeDict: Record<string, unknown>;
  bundleJws: string;
  releaseRootPub: KeyObject;
  spki: Buffer;
  ak: { publicKey: KeyObject; privateKey: KeyObject };
}

async function buildAzScenario(
  allowedVtpmPcrs?: Record<string, string[]> | null,
): Promise<AzScenario> {
  const chain = await buildChain();
  const { publicKey: rrPub, privateKey: rrPriv } =
    generateKeyPairSync("ed25519");
  const manifest = buildManifest(rrPriv);
  const bundle = buildBundle(chain, {
    tagHex: manifest.tagHex,
    releaseRootPriv: rrPriv,
    releaseRootPub: rrPub,
    allowedVtpmPcrs,
  });

  const spki = Buffer.from(SPKI_HEX, "hex");
  const tag = Buffer.from(manifest.tagHex, "hex");

  const ak = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const runtimeData = buildRuntimeData(ak.publicKey);
  const rd32 = createHash("sha256").update(runtimeData).digest();
  const snp = buildSnpBodyWithRd32(chain, rd32);
  const hcl = buildHclReport(snp, runtimeData);

  const pcrs: Buffer[] = [0, 1, 2].map((i) => Buffer.alloc(32, i));
  const pcrDigest = createHash("sha256").update(Buffer.concat(pcrs)).digest();
  const extraData = createHash("sha256").update(spki).update(tag).digest();
  const quoteMsg = buildTpmsAttest(extraData, pcrDigest);

  const signer = createSign("RSA-SHA256");
  signer.update(quoteMsg);
  signer.end();
  const sig = signer.sign(ak.privateKey);

  const envelopeDict: Record<string, unknown> = {
    schema: "tresor.attestation/v1.az-snp-vtpm",
    workload: WORKLOAD,
    hcl_report_b64: hcl.toString("base64"),
    tpm_quote: {
      message_b64: quoteMsg.toString("base64"),
      signature_b64: sig.toString("base64"),
      pcrs_sha256_hex: pcrs.map((p) => p.toString("hex")),
    },
    vcek_chain_pem: chain.chainPem,
    tls_spki_sha256: SPKI_HEX,
    workload_identity_tag: manifest.tagHex,
    workload_identity_manifest_jws: manifest.jws,
    trust_bundle_url: TRUST_BUNDLE_URL,
    issued_at: toRfc3339Z(new Date()),
    max_age_seconds: 600,
  };
  return {
    envelopeDict,
    bundleJws: bundle.jws,
    releaseRootPub: rrPub,
    spki,
    ak,
  };
}

// ── Happy path ──────────────────────────────────────────────────────

describe("verifyAzVTPM (v1.az-snp-vtpm)", () => {
  it("retains legacy 32-byte extraData and rejects run64 in both Node APIs", async () => {
    const sc = await buildAzScenario();
    const env = parseEnvelopeAzVTPM(sc.envelopeDict);
    const legacyQuote = parseTPMSAttest(Buffer.from(env.tpmQuote.messageB64, "base64"));
    expect(legacyQuote.extraData).toHaveLength(32);
    const verified = verifyAzVTPM(env, sc.bundleJws, sc.releaseRootPub, sc.spki);
    expect(verified).not.toBeInstanceOf(Promise);
    expect(verifyEnvelopeJson(sc.envelopeDict, sc.bundleJws, sc.releaseRootPub, sc.spki))
      .toEqual(verified);
    const message = buildTpmsAttest(
      Buffer.concat([legacyQuote.extraData, Buffer.alloc(32, 0x7a)]),
      legacyQuote.pcrDigest,
    );
    const signer = createSign("RSA-SHA256");
    signer.update(message);
    const signature = signer.sign(sc.ak.privateKey);
    const run64 = {
      ...sc.envelopeDict,
      tpm_quote: {
        message_b64: message.toString("base64"),
        signature_b64: signature.toString("base64"),
        pcrs_sha256_hex: env.tpmQuote.pcrsSha256Hex,
      },
    };
    expect(() => verifyAzVTPM(parseEnvelopeAzVTPM(run64), sc.bundleJws, sc.releaseRootPub, sc.spki))
      .toThrow(TPMQuoteQualifyingDataMismatchError);
    expect(() => verifyEnvelopeJson(run64, sc.bundleJws, sc.releaseRootPub, sc.spki))
      .toThrow(TPMQuoteQualifyingDataMismatchError);
  });

  it("happy path", async () => {
    const sc = await buildAzScenario();
    const env = parseEnvelopeAzVTPM(sc.envelopeDict);
    const out = verifyAzVTPM(env, sc.bundleJws, sc.releaseRootPub, sc.spki);
    expect(out.tlsSpkiSha256).toBe(SPKI_HEX);
    expect(out.measurement).toBe(MEASUREMENT_HEX);
    expect(out.workloadIdentityTag).toBe(env.workloadIdentityTag);
  });

  it("dispatcher routes az-snp-vtpm via verifyEnvelopeJson", async () => {
    const sc = await buildAzScenario();
    const out = verifyEnvelopeJson(
      sc.envelopeDict,
      sc.bundleJws,
      sc.releaseRootPub,
      sc.spki,
    );
    expect(out.measurement).toBe(MEASUREMENT_HEX);
  });
});

// ── Parser unit tests ───────────────────────────────────────────────

describe("HCL splitter / runtime_data / TPMS_ATTEST parsers", () => {
  it("rejects bad HCL magic", () => {
    const bad = Buffer.alloc(32 + 1184 + 12 + 8);
    bad.write("XXXX", 0, 4, "ascii");
    expect(() => splitHCLReport(bad)).toThrow(HCLReportMalformedError);
  });

  it("rejects non-SNP report_type", () => {
    const buf = Buffer.alloc(32 + 1184 + 12 + 8);
    buf.write("HCLA", 0, 4, "ascii");
    buf.writeUInt32LE(7, 12);
    expect(() => splitHCLReport(buf)).toThrow(/report_type/);
  });

  it("rejects missing AK", () => {
    expect(() =>
      extractAKFromRuntimeData(Buffer.from('{"keys":[]}', "utf-8")),
    ).toThrow(RuntimeDataMalformedError);
  });

  it("rejects wrong kid", () => {
    expect(() =>
      extractAKFromRuntimeData(
        Buffer.from(
          '{"keys":[{"kty":"RSA","kid":"other","n":"' +
            b64u(Buffer.from("AA", "hex")) +
            '","e":"AQAB"}]}',
          "utf-8",
        ),
      ),
    ).toThrow(RuntimeDataMalformedError);
  });

  it("rejects bad TPMS_ATTEST magic", () => {
    expect(() => parseTPMSAttest(Buffer.alloc(32))).toThrow(
      TPMQuoteMalformedError,
    );
  });

  it("round-trips a minimal TPMS_ATTEST", () => {
    const extra = Buffer.alloc(32, 0xee);
    const pcr = Buffer.alloc(32, 0xaa);
    const q = parseTPMSAttest(buildTpmsAttest(extra, pcr));
    expect(Buffer.compare(q.extraData, extra)).toBe(0);
    expect(Buffer.compare(q.pcrDigest, pcr)).toBe(0);
  });
});

// ── Negative paths ──────────────────────────────────────────────────

describe("verifyAzVTPM negative paths", () => {
  it.each([
    ["the bundle approves no PCR values", null],
    ["a quoted value is not approved", { ...AZ_PCR_POLICY, 2: ["ff".repeat(32)] }],
    ["a quoted PCR is unpinned", { 0: AZ_PCR_POLICY[0]!, 1: AZ_PCR_POLICY[1]! }],
    ["a pinned PCR is not in the quote", { ...AZ_PCR_POLICY, 7: ["07".repeat(32)] }],
  ])("rejects the quote when %s", async (_name, policy) => {
    const sc = await buildAzScenario(policy);
    expect(() =>
      verifyAzVTPM(
        parseEnvelopeAzVTPM(sc.envelopeDict),
        sc.bundleJws,
        sc.releaseRootPub,
        sc.spki,
      ),
    ).toThrow(TPMQuotePCRPolicyMismatchError);
  });

  it("rejects AK binding mismatch", async () => {
    const chain = await buildChain();
    const { publicKey: rrPub, privateKey: rrPriv } =
      generateKeyPairSync("ed25519");
    const manifest = buildManifest(rrPriv);
    const bundle = buildBundle(chain, {
      tagHex: manifest.tagHex,
      releaseRootPriv: rrPriv,
      releaseRootPub: rrPub,
    });

    const spki = Buffer.from(SPKI_HEX, "hex");
    const tag = Buffer.from(manifest.tagHex, "hex");
    const ak = generateKeyPairSync("rsa", { modulusLength: 2048 });
    const runtimeData = buildRuntimeData(ak.publicKey);
    // Bind SNP to wrong rd32.
    const snp = buildSnpBodyWithRd32(chain, Buffer.alloc(32));
    const hcl = buildHclReport(snp, runtimeData);
    const pcrs = [0, 1, 2].map((i) => Buffer.alloc(32, i));
    const pcrDigest = createHash("sha256").update(Buffer.concat(pcrs)).digest();
    const extraData = createHash("sha256").update(spki).update(tag).digest();
    const quoteMsg = buildTpmsAttest(extraData, pcrDigest);
    const signer = createSign("RSA-SHA256");
    signer.update(quoteMsg);
    signer.end();
    const sig = signer.sign(ak.privateKey);

    const envDict = {
      schema: "tresor.attestation/v1.az-snp-vtpm",
      workload: WORKLOAD,
      hcl_report_b64: hcl.toString("base64"),
      tpm_quote: {
        message_b64: quoteMsg.toString("base64"),
        signature_b64: sig.toString("base64"),
        pcrs_sha256_hex: pcrs.map((p) => p.toString("hex")),
      },
      vcek_chain_pem: chain.chainPem,
      tls_spki_sha256: SPKI_HEX,
      workload_identity_tag: manifest.tagHex,
      workload_identity_manifest_jws: manifest.jws,
      trust_bundle_url: TRUST_BUNDLE_URL,
      issued_at: toRfc3339Z(new Date()),
      max_age_seconds: 600,
    };
    const env = parseEnvelopeAzVTPM(envDict);
    expect(() => verifyAzVTPM(env, bundle.jws, rrPub, spki)).toThrow(
      AKBindingMismatchError,
    );
  });

  it("rejects qualifyingData mismatch (or sig invalid)", async () => {
    const sc = await buildAzScenario();
    const bad = buildTpmsAttest(Buffer.alloc(32, 0x33), Buffer.alloc(32, 0x44));
    (sc.envelopeDict.tpm_quote as Record<string, unknown>).message_b64 =
      bad.toString("base64");
    const env = parseEnvelopeAzVTPM(sc.envelopeDict);
    expect(() =>
      verifyAzVTPM(env, sc.bundleJws, sc.releaseRootPub, sc.spki),
    ).toThrow(TPMQuoteQualifyingDataMismatchError);
  });

  it("rejects PCR digest mismatch", async () => {
    const sc = await buildAzScenario();
    const tpmObj = sc.envelopeDict.tpm_quote as Record<string, unknown>;
    const pcrs = [...(tpmObj.pcrs_sha256_hex as string[])];
    pcrs[0] = "ff".repeat(32);
    tpmObj.pcrs_sha256_hex = pcrs;
    const env = parseEnvelopeAzVTPM(sc.envelopeDict);
    expect(() =>
      verifyAzVTPM(env, sc.bundleJws, sc.releaseRootPub, sc.spki),
    ).toThrow(TPMQuotePCRDigestMismatchError);
  });

  it("rejects invalid signature", async () => {
    const sc = await buildAzScenario();
    const tpmObj = sc.envelopeDict.tpm_quote as Record<string, unknown>;
    const sig = Buffer.from(tpmObj.signature_b64 as string, "base64");
    sig[0] ^= 0x01;
    tpmObj.signature_b64 = sig.toString("base64");
    const env = parseEnvelopeAzVTPM(sc.envelopeDict);
    expect(() =>
      verifyAzVTPM(env, sc.bundleJws, sc.releaseRootPub, sc.spki),
    ).toThrow(TPMQuoteSignatureInvalidError);
  });
});

// silence "unused" for type-only re-exports above
const _unused: TPMQuoteQualifyingDataMismatchError | undefined = undefined;
void _unused;
