/**
 * Synthetic test fixtures: AMD-shape ECDSA-P384 chain, signed SNP report,
 * signed Ed25519 trust bundle. Generated at test time — no checked-in
 * binary blobs.
 *
 * Mirrors `attest/python/tests/conftest.py`.
 */

import {
  createHash,
  createPrivateKey,
  createSign,
  generateKeyPairSync,
  type KeyObject,
  KeyObject as KeyObjectClass,
} from "node:crypto";

import * as x509 from "@peculiar/x509";

import { signBundle } from "../src/bundle.js";
import { encodeReportSignature } from "../src/snp.js";

// Node 20+ exposes a Web Crypto-compatible `crypto.subtle`.
x509.cryptoProvider.set(
  globalThis.crypto as unknown as Cryptorypto as unknown as Crypto,
);

export const SPKI_HEX = "11".repeat(32);
export const TAG_HEX = "22".repeat(32);
export const MEASUREMENT_HEX = "ab".repeat(48);
export const WORKLOAD = "router";
export const TRUST_BUNDLE_URL = "https://trust.example.test/api/router.json";

export interface SyntheticChain {
  rootPem: string;
  leafPrivateKey: KeyObject;
  /** leaf + intermediate, no root */
  chainPem: string;
}

async function buildEcdsaP384KeyPair(): Promise<{
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}> {
  const crypto = x509.cryptoProvider.get();
  return crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-384" },
    true,
    ["sign", "verify"],
  );
}

async function buildCert(
  subject: string,
  spki: { publicKey: CryptoKey; privateKey: CryptoKey },
  issuer: { name: string; key: CryptoKey } | null,
  ca: boolean,
  validDays: number,
): Promise<x509.X509Certificate> {
  const now = new Date();
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: Math.floor(Math.random() * 0xffffff).toString(16),
    subject: `CN=${subject}`,
    issuer: issuer ? `CN=${issuer.name}` : `CN=${subject}`,
    notBefore: new Date(now.getTime() - 5 * 60_000),
    notAfter: new Date(now.getTime() + validDays * 86_400_000),
    signingAlgorithm: { name: "ECDSA", hash: "SHA-384" },
    publicKey: spki.publicKey,
    signingKey: issuer?.key ?? spki.privateKey,
    extensions: [new x509.BasicConstraintsExtension(ca, undefined, true)],
  });
  return cert;
}

async function exportPrivateKeyAsKeyObject(key: CryptoKey): Promise<KeyObject> {
  const pkcs8 = await x509.cryptoProvider.get().subtle.exportKey("pkcs8", key);
  return createPrivateKey({
    key: Buffer.from(pkcs8),
    format: "der",
    type: "pkcs8",
  });
}

export async function buildChain(
  opts: {
    rootCn?: string;
  } = {},
): Promise<SyntheticChain> {
  const rootCn = opts.rootCn ?? "Synthetic AMD ARK";
  const rootKp = await buildEcdsaP384KeyPair();
  const root = await buildCert(rootCn, rootKp, null, true, 3650);

  const askKp = await buildEcdsaP384KeyPair();
  const ask = await buildCert(
    "Synthetic ASK",
    askKp,
    { name: rootCn, key: rootKp.privateKey },
    true,
    1825,
  );

  const vcekKp = await buildEcdsaP384KeyPair();
  const vcek = await buildCert(
    "Synthetic VCEK",
    vcekKp,
    { name: "Synthetic ASK", key: askKp.privateKey },
    false,
    365,
  );

  const leafPrivateKey = await exportPrivateKeyAsKeyObject(vcekKp.privateKey);

  return {
    rootPem: root.toString("pem") + "\n",
    leafPrivateKey,
    chainPem: vcek.toString("pem") + "\n" + ask.toString("pem") + "\n",
  };
}

export interface SyntheticReport {
  raw: Uint8Array;
  measurementHex: string;
  reportData32: Uint8Array;
}

export interface BuildSnpReportOptions {
  spkiHex?: string;
  tagHex?: string;
  measurementHex?: string;
  bootLoader?: number;
  snpTcb?: number;
  microcode?: number;
}

export function buildSnpReport(
  chain: SyntheticChain,
  opts: BuildSnpReportOptions = {},
): SyntheticReport {
  const spkiHex = opts.spkiHex ?? SPKI_HEX;
  const tagHex = opts.tagHex ?? TAG_HEX;
  const measurementHex = opts.measurementHex ?? MEASUREMENT_HEX;

  const body = Buffer.alloc(0x2a0);
  // MEASUREMENT
  Buffer.from(measurementHex, "hex").copy(body, 0x90);
  // REPORT_DATA = SHA-256(spki || tag) || zeros
  const rd32 = createHash("sha256")
    .update(Buffer.from(spkiHex, "hex"))
    .update(Buffer.from(tagHex, "hex"))
    .digest();
  rd32.copy(body, 0x50);
  // REPORTED_TCB at 0x180: boot_loader, tee, _, _, _, _, snp, microcode
  body[0x180] = opts.bootLoader ?? 1;
  body[0x181] = 0;
  body[0x186] = opts.snpTcb ?? 5;
  body[0x187] = opts.microcode ?? 100;

  // Sign body[0:0x2A0] with the VCEK leaf (ECDSA-P384, SHA-384).
  const signer = createSign("SHA384");
  signer.update(body);
  signer.end();
  const derSig = signer.sign(chain.leafPrivateKey);

  const { r, s } = decodeDerEcdsaSig(derSig);
  return {
    raw: encodeReportSignature(body, r, s),
    measurementHex,
    reportData32: rd32,
  };
}

function decodeDerEcdsaSig(der: Buffer): { r: bigint; s: bigint } {
  // SEQUENCE { INTEGER r, INTEGER s }
  if (der[0] !== 0x30) throw new Error("not DER SEQUENCE");
  let i = 2;
  if (der[1]! & 0x80) i = 2 + (der[1]! & 0x7f);
  if (der[i] !== 0x02) throw new Error("expected INTEGER");
  const rLen = der[i + 1]!;
  const r = bytesToBigint(der.slice(i + 2, i + 2 + rLen));
  i = i + 2 + rLen;
  if (der[i] !== 0x02) throw new Error("expected INTEGER");
  const sLen = der[i + 1]!;
  const s = bytesToBigint(der.slice(i + 2, i + 2 + sLen));
  return { r, s };
}

function bytesToBigint(b: Buffer): bigint {
  let n = 0n;
  for (const byte of b) n = (n << 8n) | BigInt(byte);
  return n;
}

export interface SyntheticBundle {
  jws: string;
  payload: Record<string, unknown>;
  releaseRootPubKey: KeyObject;
  releaseRootPrivKey: KeyObject;
}

export interface BuildBundleOptions {
  measurementHex?: string;
  tagHex?: string;
  validDays?: number;
  bootLoaderMin?: number;
  snpMin?: number;
  microcodeMin?: number;
  /** Offset in ms applied to issuedAt relative to now. */
  issuedOffsetMs?: number;
  workload?: string;
  amdRootCaPem?: string;
  /** Reuse an existing release-root keypair instead of generating one. */
  releaseRootPriv?: KeyObject;
  releaseRootPub?: KeyObject;
  /** If "sha256", emit a JWS that pre-hashes the signing input (spec §8b). */
  sigTransform?: "sha256";
  /** Azure vTPM PCR policy; `null` omits it. Defaults to AZ_PCR_POLICY. */
  allowedVtpmPcrs?: Record<string, string[]> | null;
}

/** PCR values the synthetic Azure vTPM quote carries (PCRs 0..2). */
export const AZ_PCR_POLICY: Record<string, string[]> = Object.fromEntries(
  [0, 1, 2].map((i) => [String(i), [Buffer.alloc(32, i).toString("hex")]]),
);

export function buildBundle(
  chain: SyntheticChain,
  opts: BuildBundleOptions = {},
): SyntheticBundle {
  let publicKey: KeyObject;
  let privateKey: KeyObject;
  if (opts.releaseRootPriv && opts.releaseRootPub) {
    publicKey = opts.releaseRootPub;
    privateKey = opts.releaseRootPriv;
  } else {
    ({ publicKey, privateKey } = generateKeyPairSync("ed25519"));
  }
  const now = new Date();
  const issuedAt = new Date(
    now.getTime() + (opts.issuedOffsetMs ?? -5 * 60_000),
  );
  const validUntil = new Date(
    now.getTime() + (opts.validDays ?? 30) * 86_400_000,
  );
  const payload: Record<string, unknown> = {
    schema: "tresor.trust-bundle/v1",
    version: 1,
    workload: opts.workload ?? WORKLOAD,
    issued_at: toRfc3339Z(issuedAt),
    valid_until: toRfc3339Z(validUntil),
    allowed_hw_measurements: [opts.measurementHex ?? MEASUREMENT_HEX],
    allowed_workload_identity_tags: [opts.tagHex ?? TAG_HEX],
    min_tcb: {
      boot_loader: opts.bootLoaderMin ?? 0,
      snp: opts.snpMin ?? 0,
      microcode: opts.microcodeMin ?? 0,
    },
    amd_root_ca_pem: opts.amdRootCaPem ?? chain.rootPem,
    receipt_jwks: { keys: [] },
  };
  if (opts.allowedVtpmPcrs !== null) {
    payload["allowed_vtpm_pcrs"] = opts.allowedVtpmPcrs ?? AZ_PCR_POLICY;
  }
  const jws = signBundle(payload, privateKey, {
    sigTransform: opts.sigTransform,
  });
  return {
    jws,
    payload,
    releaseRootPubKey: publicKey,
    releaseRootPrivKey: privateKey,
  };
}

function toRfc3339Z(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export interface SyntheticManifest {
  jws: string;
  tagHex: string;
  payload: Record<string, unknown>;
}

export interface BuildManifestOptions {
  workload?: string;
  version?: string;
  imageDigest?: string;
  binaryDigest?: string;
  buildMetadata?: Record<string, unknown>;
}

export function buildManifest(
  privateKey: KeyObject,
  opts: BuildManifestOptions = {},
): SyntheticManifest {
  const payload: Record<string, unknown> = {
    schema: "workload-identity/v1",
    workload: opts.workload ?? WORKLOAD,
    version: opts.version ?? "v1.42.3",
    image_digest: opts.imageDigest ?? `sha256:${"a".repeat(64)}`,
    binary_digest: opts.binaryDigest ?? `sha256:${"b".repeat(64)}`,
    build_metadata: opts.buildMetadata ?? {
      git_commit: "abc123",
      built_at: "2026-01-01T00:00:00Z",
    },
  };
  // Reuse signBundle: same EdDSA compact-JWS shape applies to the manifest.
  const jws = signBundle(payload, privateKey);
  const tagHex = createHash("sha256")
    .update(Buffer.from(jws, "ascii"))
    .digest("hex");
  return { jws, tagHex, payload };
}

/** Default placeholder manifest used by tests that don't run `verify()`. */
const DEFAULT_MANIFEST_JWS = (() => {
  const { privateKey } = generateKeyPairSync("ed25519");
  return signBundle({ schema: "workload-identity/v1" }, privateKey);
})();

export interface EnvelopeDictOptions {
  tagHex?: string;
  manifestJws?: string;
}

export function envelopeDict(
  chain: SyntheticChain,
  report: SyntheticReport,
  opts: EnvelopeDictOptions = {},
): Record<string, unknown> {
  return {
    schema: "tresor.attestation/v1",
    workload: WORKLOAD,
    snp_report_b64: Buffer.from(report.raw).toString("base64"),
    vcek_chain_pem: chain.chainPem,
    tls_spki_sha256: SPKI_HEX,
    workload_identity_tag: opts.tagHex ?? TAG_HEX,
    workload_identity_manifest_jws: opts.manifestJws ?? DEFAULT_MANIFEST_JWS,
    trust_bundle_url: TRUST_BUNDLE_URL,
    issued_at: toRfc3339Z(new Date()),
    max_age_seconds: 600,
  };
}

export interface VerifyScenario {
  bundle: SyntheticBundle;
  manifest: SyntheticManifest;
  releaseRootPub: KeyObject;
  releaseRootPriv: KeyObject;
}

/**
 * Convenience helper for tests that need a fully-consistent
 * release-root / manifest / bundle triple. Pass the result's
 * `manifest.tagHex` to `buildSnpReport`/`envelopeDict`.
 */
export function setupRelease(
  chain: SyntheticChain,
  bundleOpts: BuildBundleOptions = {},
  manifestOpts: BuildManifestOptions = {},
): VerifyScenario {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const manifest = buildManifest(privateKey, manifestOpts);
  const bundle = buildBundle(chain, {
    tagHex: manifest.tagHex,
    releaseRootPriv: privateKey,
    releaseRootPub: publicKey,
    ...bundleOpts,
  });
  return {
    bundle,
    manifest,
    releaseRootPub: publicKey,
    releaseRootPriv: privateKey,
  };
}

// Re-export a no-op symbol so KeyObjectClass isn't dropped by tree-shaker.
export const _keep: typeof KeyObjectClass = KeyObjectClass;
