import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import * as x509 from "@peculiar/x509";
import { beforeAll, describe, expect, it } from "vitest";
import { signBundle } from "../src/bundle.js";
import {
  AKBindingMismatchError,
  BundleExpiredError,
  AMDRootMissingError,
  BundleSignatureError,
  EnvelopeMalformedError,
  IdentityTagNotAllowedError,
  MeasurementNotAllowedError,
  ReportDataMismatchError,
  SchemaMismatchError,
  SNPReportSignatureError,
  SPKIMismatchError,
  TCBBelowFloorError,
  TPMQuoteMalformedError,
  TPMQuotePCRDigestMismatchError,
  TPMQuotePCRPolicyMismatchError,
  TPMQuoteQualifyingDataMismatchError,
  TPMQuoteSignatureInvalidError,
  VCEKChainInvalidError,
  WorkloadManifestMismatchError,
  WorkloadManifestSignatureInvalidError,
  WorkloadManifestTagMismatchError,
  verifyHardwareEvidence,
  type HardwareEvidence,
} from "../src/web/index.js";
import { verifySilicon } from "../src/web/silicon.js";
import {
  buildChain,
  buildManifest,
  MEASUREMENT_HEX,
  setupRelease,
  SPKI_HEX,
  type SyntheticChain,
} from "./fixtures.js";

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");
const b64 = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString("base64");
const hash = async (bytes: Uint8Array): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
const options = { expectedWorkload: "orchestrator" };
let chain: SyntheticChain;
let signingKey: CryptoKey;

beforeAll(async () => {
  chain = await buildChain();
  signingKey = await crypto.subtle.importKey(
    "pkcs8",
    chain.leafPrivateKey.export({ format: "der", type: "pkcs8" }),
    { name: "ECDSA", namedCurve: "P-384" },
    false,
    ["sign"],
  );
});

async function report(data: Uint8Array): Promise<Uint8Array> {
  const raw = new Uint8Array(1184);
  raw.set(data, 0x50);
  raw.set(Buffer.from(MEASUREMENT_HEX, "hex"), 0x90);
  raw[0x180] = 1;
  raw[0x186] = 5;
  raw[0x187] = 100;
  await signReport(raw);
  return raw;
}

async function signReport(raw: Uint8Array): Promise<void> {
  const signature = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-384" },
      signingKey,
      raw.slice(0, 0x2a0),
    ),
  );
  raw.fill(0, 0x2a0);
  raw.set(signature.slice(0, 48).reverse(), 0x2a0);
  raw.set(signature.slice(48).reverse(), 0x2a0 + 72);
}

function hcl(report: Uint8Array, runtime: Uint8Array): Uint8Array {
  const out = new Uint8Array(1236 + runtime.length);
  const v = new DataView(out.buffer);
  out.set(new TextEncoder().encode("HCLA"));
  v.setUint32(4, 1, true);
  v.setUint32(8, out.length, true);
  v.setUint32(12, 2, true);
  out.set(report, 32);
  v.setUint32(1216, runtime.length + 8, true);
  v.setUint32(1220, 1, true);
  v.setUint32(1224, 2, true);
  v.setUint32(1228, 1, true);
  v.setUint32(1232, runtime.length, true);
  out.set(runtime, 1236);
  return out;
}

function quote(data: Uint8Array, digest: Uint8Array): Uint8Array {
  const out = new Uint8Array(
    6 + 2 + 2 + data.length + 25 + 4 + 6 + 2 + digest.length,
  );
  const v = new DataView(out.buffer);
  v.setUint32(0, 0xff544347);
  v.setUint16(4, 0x8018);
  v.setUint16(8, data.length);
  out.set(data, 10);
  let pos = 10 + data.length + 25;
  v.setUint32(pos, 1);
  pos += 4;
  v.setUint16(pos, 0x000b);
  pos += 2;
  out[pos++] = 3;
  out[pos++] = 7;
  pos += 2; // PCRs 0, 1, 2
  v.setUint16(pos, digest.length);
  out.set(digest, pos + 2);
  return out;
}

async function scenario(profile: HardwareEvidence["profile"] = "snp") {
  const release = setupRelease(
    chain,
    { workload: "orchestrator" },
    { workload: "orchestrator" },
  );
  const root = await crypto.subtle.importKey(
    "spki",
    release.releaseRootPub.export({ format: "der", type: "spki" }),
    "Ed25519",
    false,
    ["verify"],
  );
  const binding = Buffer.concat([
    Buffer.from(SPKI_HEX, "hex"),
    Buffer.from(release.manifest.tagHex, "hex"),
  ]);
  const expected = new Uint8Array(64);
  expected.set(await hash(binding));
  expected.set(
    await hash(new TextEncoder().encode("canonical challenged run context")),
    32,
  );
  const common = {
    type: "hardware-seal-key" as const,
    schema: "tresor.seal-key-evidence/v1" as const,
    tls_spki_sha256: SPKI_HEX,
    workload_identity_tag: release.manifest.tagHex,
    workload_identity_manifest_jws: release.manifest.jws,
    trust_bundle_url: "https://untrusted.example.test/bundle",
    workload: "orchestrator",
    report_data_hex: hex(expected),
    vcek_chain_pem: chain.chainPem,
  };
  const resignBundle = (overrides: Record<string, unknown>) =>
    signBundle(
      { ...release.bundle.payload, ...overrides },
      release.releaseRootPriv,
    );
  const snp = await report(expected);
  const evidenceSnp: HardwareEvidence = {
    ...common,
    profile: "snp",
    snp_report_b64: b64(snp),
  };
  if (profile === "snp") {
    return {
      evidence: evidenceSnp,
      snp,
      root,
      expected,
      release,
      resignBundle,
    };
  }
  const ak = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", ak.publicKey);
  const runtime = new TextEncoder().encode(
    JSON.stringify({
      keys: [{ kid: "HCLAkPub", kty: "RSA", n: jwk.n, e: jwk.e }],
    }),
  );
  const runtimeHash = new Uint8Array(64);
  runtimeHash.set(await hash(runtime));
  const hclSnp = await report(runtimeHash);
  const pcrs = [0, 1, 2].map((i) => new Uint8Array(32).fill(i));
  const message = quote(expected, await hash(Buffer.concat(pcrs)));
  const signature = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", ak.privateKey, message),
  );
  const evidence: HardwareEvidence = {
    ...common,
    profile: "az-snp-vtpm",
    hcl_report_b64: b64(hcl(hclSnp, runtime)),
    ak_pub_b64: b64(
      new Uint8Array(await crypto.subtle.exportKey("spki", ak.publicKey)),
    ),
    tpm_quote: {
      message_b64: b64(message),
      signature_b64: b64(signature),
      pcrs_sha256_hex: pcrs.map(hex),
    },
  };
  return {
    evidence,
    snp: hclSnp,
    root,
    expected,
    release,
    resignBundle,
    ak,
    runtime,
    message,
  };
}

describe("browser challenged hardware verifier", () => {
  for (const profile of ["snp", "az-snp-vtpm"] as const) {
    it(`authenticates ${profile} with real certificate/report/quote signatures`, async () => {
      const s = await scenario(profile);
      const got = await verifyHardwareEvidence(
        s.evidence,
        s.release.bundle.jws,
        s.root,
        s.expected,
        {
          ...options,
          expectedTlsSpkiSha256: SPKI_HEX,
        },
      );
      expect(got).toMatchObject({
        profile,
        tlsSpkiSha256: SPKI_HEX,
        workloadIdentityTag: s.release.manifest.tagHex,
        measurement: MEASUREMENT_HEX,
        bundleVersion: 1,
        reportData: s.expected,
        workloadManifest: { workload: "orchestrator" },
      });
      expect(got.bundleValidUntil).toEqual(
        new Date(String(s.release.bundle.payload.valid_until)),
      );
    });

    it(`${profile}: rejects a stale last-half challenge even when the claim is updated`, async () => {
      const s = await scenario(profile);
      const expected = new Uint8Array(s.expected);
      expected[63] ^= 1;
      await expect(
        verifyHardwareEvidence(
          { ...s.evidence, report_data_hex: hex(expected) },
          s.release.bundle.jws,
          s.root,
          expected,
          options,
        ),
      ).rejects.toBeInstanceOf(
        profile === "snp"
          ? ReportDataMismatchError
          : TPMQuoteQualifyingDataMismatchError,
      );
    });
  }

  it("az-snp-vtpm: accepts a quote that commits to SHA-256 of the 64-byte challenge", async () => {
    const s = await scenario("az-snp-vtpm");
    if (!("ak" in s)) throw new Error("expected the az-snp-vtpm scenario");
    const pcrs = [0, 1, 2].map((i) => new Uint8Array(32).fill(i));
    const message = quote(await hash(s.expected), await hash(Buffer.concat(pcrs)));
    const signature = new Uint8Array(
      await crypto.subtle.sign("RSASSA-PKCS1-v1_5", s.ak.privateKey, message),
    );
    const evidence = {
      ...s.evidence,
      tpm_quote: {
        ...(s.evidence as { tpm_quote: Record<string, unknown> }).tpm_quote,
        message_b64: b64(message),
        signature_b64: b64(signature),
      },
    };
    const got = await verifyHardwareEvidence(
      evidence,
      s.release.bundle.jws,
      s.root,
      s.expected,
      { ...options, expectedTlsSpkiSha256: SPKI_HEX },
    );
    expect(got).toMatchObject({
      profile: "az-snp-vtpm",
      tlsSpkiSha256: SPKI_HEX,
      reportData: s.expected,
    });
  });

  it("az-snp-vtpm: accepts an HCL report whose variable-data region is zero-padded", async () => {
    // Azure pads the HCL variable-data region with zeros up to the declared size.
    const s = await scenario("az-snp-vtpm");
    const raw = Buffer.from(s.evidence.hcl_report_b64, "base64");
    const size = raw.readUInt32LE(1216);
    const padded = Buffer.concat([raw.subarray(0, 1228 + size), Buffer.alloc(32, 0)]);
    padded.writeUInt32LE(size + 32, 1216);
    const got = await verifyHardwareEvidence(
      { ...s.evidence, hcl_report_b64: padded.toString("base64") },
      s.release.bundle.jws,
      s.root,
      s.expected,
      { ...options, expectedTlsSpkiSha256: SPKI_HEX },
    );
    expect(got).toMatchObject({ profile: "az-snp-vtpm", tlsSpkiSha256: SPKI_HEX });
  });

  it("az-snp-vtpm: rejects a 32-byte extraData that is not the challenge hash", async () => {
    const s = await scenario("az-snp-vtpm");
    if (!("ak" in s)) throw new Error("expected the az-snp-vtpm scenario");
    const pcrs = [0, 1, 2].map((i) => new Uint8Array(32).fill(i));
    const unrelated = new Uint8Array(64).fill(9);
    const message = quote(await hash(unrelated), await hash(Buffer.concat(pcrs)));
    const signature = new Uint8Array(
      await crypto.subtle.sign("RSASSA-PKCS1-v1_5", s.ak.privateKey, message),
    );
    const evidence = {
      ...s.evidence,
      tpm_quote: {
        ...(s.evidence as { tpm_quote: Record<string, unknown> }).tpm_quote,
        message_b64: b64(message),
        signature_b64: b64(signature),
      },
    };
    await expect(
      verifyHardwareEvidence(
        evidence,
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(TPMQuoteQualifyingDataMismatchError);
  });

  it("never treats report_data_hex as signature proof", async () => {
    const s = await scenario();
    s.snp[0x50] ^= 1;
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, snp_report_b64: b64(s.snp) },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(SNPReportSignatureError);
  });

  it("rejects validly signed SNP data with a different last half", async () => {
    const s = await scenario();
    s.snp[0x8f] ^= 1;
    await signReport(s.snp);
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, snp_report_b64: b64(s.snp) },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(ReportDataMismatchError);
  });

  it("rejects incorrect binding in expectedReportData", async () => {
    const s = await scenario();
    s.expected[0] ^= 1;
    await expect(
      verifyHardwareEvidence(
        s.evidence,
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(ReportDataMismatchError);
  });

  it("pins root certificates, not subject names", async () => {
    const s = await scenario();
    const impostor = await buildChain(); // Identical subject names, different keys.
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, vcek_chain_pem: chain.chainPem + chain.rootPem },
        s.resignBundle({ amd_root_ca_pem: impostor.rootPem }),
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(VCEKChainInvalidError);
  });

  it("rejects incomplete certificate chains", async () => {
    const s = await scenario();
    await expect(
      verifyHardwareEvidence(
        {
          ...s.evidence,
          vcek_chain_pem: chain.chainPem.match(
            /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/,
          )![0],
        },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(VCEKChainInvalidError);
  });

  it("checks certificate validity independently of bundle validity", async () => {
    const s = await scenario();
    const now = new Date(Date.now() + 400 * 86400000);
    const bundle = s.resignBundle({
      issued_at: new Date(now.getTime() - 1000).toISOString(),
      valid_until: new Date(now.getTime() + 60000).toISOString(),
    });
    await expect(
      verifyHardwareEvidence(s.evidence, bundle, s.root, s.expected, {
        ...options,
        now,
      }),
    ).rejects.toBeInstanceOf(VCEKChainInvalidError);
  });

  it.each([
    [{ allowed_hw_measurements: [] }, MeasurementNotAllowedError],
    [{ allowed_workload_identity_tags: [] }, IdentityTagNotAllowedError],
    [{ min_tcb: { boot_loader: 2, snp: 0, microcode: 0 } }, TCBBelowFloorError],
    [{ min_tcb: { boot_loader: 0, snp: 6, microcode: 0 } }, TCBBelowFloorError],
    [
      { min_tcb: { boot_loader: 0, snp: 0, microcode: 101 } },
      TCBBelowFloorError,
    ],
    [{ workload: "other" }, WorkloadManifestMismatchError],
    [{ valid_until: "2000-01-01T00:00:00Z" }, BundleExpiredError],
  ])("enforces bundle policy %j", async (overrides, error) => {
    const s = await scenario();
    await expect(
      verifyHardwareEvidence(
        s.evidence,
        s.resignBundle(overrides),
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(error);
  });

  it("rejects a bundle signed by an unrelated release root", async () => {
    const s = await scenario();
    const other = setupRelease(chain);
    await expect(
      verifyHardwareEvidence(
        s.evidence,
        other.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(BundleSignatureError);
  });

  it("rejects an unrelated manifest signature", async () => {
    const s = await scenario();
    const other = setupRelease(chain);
    const manifest = buildManifest(other.releaseRootPriv, {
      workload: "orchestrator",
    });
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, workload_identity_manifest_jws: manifest.jws },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(WorkloadManifestSignatureInvalidError);
  });

  it("rejects a valid signature on a manifest whose tag differs", async () => {
    const s = await scenario();
    const manifest = buildManifest(s.release.releaseRootPriv, {
      workload: "orchestrator",
      version: "other",
    });
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, workload_identity_manifest_jws: manifest.jws },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(WorkloadManifestTagMismatchError);
  });

  it("rejects a manifest for another workload even with an allowed tag", async () => {
    const s = await scenario();
    const manifest = buildManifest(s.release.releaseRootPriv, {
      workload: "other",
    });
    await expect(
      verifyHardwareEvidence(
        {
          ...s.evidence,
          workload_identity_manifest_jws: manifest.jws,
          workload_identity_tag: manifest.tagHex,
        },
        s.resignBundle({ allowed_workload_identity_tags: [manifest.tagHex] }),
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(WorkloadManifestMismatchError);
  });

  it("enforces an independent caller SPKI pin", async () => {
    const s = await scenario();
    await expect(
      verifyHardwareEvidence(
        s.evidence,
        s.release.bundle.jws,
        s.root,
        s.expected,
        {
          ...options,
          expectedTlsSpkiSha256: "ff".repeat(32),
        },
      ),
    ).rejects.toBeInstanceOf(SPKIMismatchError);
  });

  it.each([{ schema: "other" }, { profile: "other" }, { type: "other" }])(
    "rejects unsupported schema/type/profile %j",
    async (patch) => {
      const s = await scenario();
      await expect(
        verifyHardwareEvidence(
          { ...s.evidence, ...patch },
          s.release.bundle.jws,
          s.root,
          s.expected,
          options,
        ),
      ).rejects.toBeInstanceOf(SchemaMismatchError);
    },
  );

  it("rejects malformed hex and challenge lengths", async () => {
    const s = await scenario();
    for (const patch of [
      { tls_spki_sha256: "gg".repeat(32) },
      { report_data_hex: "00" },
    ]) {
      await expect(
        verifyHardwareEvidence(
          { ...s.evidence, ...patch },
          s.release.bundle.jws,
          s.root,
          s.expected,
          options,
        ),
      ).rejects.toBeInstanceOf(EnvelopeMalformedError);
    }
    await expect(
      verifyHardwareEvidence(
        s.evidence,
        s.release.bundle.jws,
        s.root,
        s.expected.slice(0, 32),
        options,
      ),
    ).rejects.toBeInstanceOf(EnvelopeMalformedError);
  });

  it("rejects missing roots, malformed certificates/base64, and false claims", async () => {
    const s = await scenario();
    await expect(
      verifyHardwareEvidence(
        s.evidence,
        s.resignBundle({ amd_root_ca_pem: "" }),
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(AMDRootMissingError);
    await expect(
      verifyHardwareEvidence(
        {
          ...s.evidence,
          vcek_chain_pem:
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(VCEKChainInvalidError);
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, snp_report_b64: "%%%invalid" },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(EnvelopeMalformedError);
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, report_data_hex: "00".repeat(64) },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(ReportDataMismatchError);
  });

  it("verifies the SNP-bound AK and rejects substituting ak_pub_b64", async () => {
    const s = await scenario("az-snp-vtpm");
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, ak_pub_b64: b64(new Uint8Array([1, 2, 3])) },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(AKBindingMismatchError);
  });

  describe("browser certificate signature algorithms and constraints", () => {
    async function certificateChain(
      rootExtensions: x509.Extension[] = [
        new x509.BasicConstraintsExtension(true, 1, true),
      ],
    ) {
      const alg = { name: "RSA-PSS", hash: "SHA-384", saltLength: 48 };
      const rootKey = await crypto.subtle.generateKey(
        {
          name: "RSA-PSS",
          hash: "SHA-384",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
        },
        true,
        ["sign", "verify"],
      );
      const issuerKey = await crypto.subtle.generateKey(
        {
          name: "RSA-PSS",
          hash: "SHA-384",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
        },
        true,
        ["sign", "verify"],
      );
      const now = new Date();
      const common = {
        notBefore: new Date(now.getTime() - 60000),
        notAfter: new Date(now.getTime() + 60000),
        signingAlgorithm: alg,
      };
      const root = await x509.X509CertificateGenerator.create(
        {
          ...common,
          serialNumber: "01",
          subject: "CN=PSS Root",
          issuer: "CN=PSS Root",
          publicKey: rootKey.publicKey,
          signingKey: rootKey.privateKey,
          extensions: rootExtensions,
        },
        crypto,
      );
      const issuer = await x509.X509CertificateGenerator.create(
        {
          ...common,
          serialNumber: "02",
          subject: "CN=PSS ASK",
          issuer: root.subject,
          publicKey: issuerKey.publicKey,
          signingKey: rootKey.privateKey,
          extensions: [new x509.BasicConstraintsExtension(true, 0, true)],
        },
        crypto,
      );
      const original = new x509.X509Certificate(
        chain.chainPem.match(
          /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/,
        )![0],
      );
      const leaf = await x509.X509CertificateGenerator.create(
        {
          ...common,
          serialNumber: "03",
          subject: "CN=PSS VCEK",
          issuer: issuer.subject,
          publicKey: await original.publicKey.export(crypto),
          signingKey: issuerKey.privateKey,
          extensions: [
            new x509.BasicConstraintsExtension(false, undefined, true),
            new x509.KeyUsagesExtension(
              x509.KeyUsageFlags.digitalSignature,
              true,
            ),
          ],
        },
        crypto,
      );
      return {
        root: root.toString("pem"),
        chain: leaf.toString("pem") + "\n" + issuer.toString("pem"),
      };
    }

    it("verifies RSA-PSS/SHA-384 ASK and VCEK certificates using WebCrypto", async () => {
      const c = await certificateChain();
      const got = await verifySilicon(
        await report(new Uint8Array(64)),
        c.chain,
        c.root,
        new Date(),
      );
      expect(got.measurement).toBe(MEASUREMENT_HEX);
    });

    it.each([
      [new x509.BasicConstraintsExtension(true, 0, true)],
      [
        new x509.BasicConstraintsExtension(true, 1, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature, true),
      ],
      [
        new x509.BasicConstraintsExtension(true, 1, true),
        new x509.Extension("1.2.3.4", true, new Uint8Array([5, 0])),
      ],
    ])(
      "rejects path length, key usage, or unimplemented critical constraints",
      async (...extensions) => {
        const c = await certificateChain(extensions);
        await expect(
          verifySilicon(
            await report(new Uint8Array(64)),
            c.chain,
            c.root,
            new Date(),
          ),
        ).rejects.toBeInstanceOf(VCEKChainInvalidError);
      },
    );

    it("rejects tampered certificate signatures", async () => {
      const c = await certificateChain();
      const blocks = c.chain.match(
        /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
      )!;
      const der = new Uint8Array(new x509.X509Certificate(blocks[0]!).rawData);
      der[der.length - 1] ^= 1;
      const tampered = `-----BEGIN CERTIFICATE-----\n${b64(der)}\n-----END CERTIFICATE-----\n${blocks[1]}`;
      await expect(
        verifySilicon(
          await report(new Uint8Array(64)),
          tampered,
          c.root,
          new Date(),
        ),
      ).rejects.toBeInstanceOf(VCEKChainInvalidError);
    });
  });

  it("rejects runtime data not bound by the signed SNP report", async () => {
    const s = await scenario("az-snp-vtpm");
    const changed = new TextEncoder().encode(
      new TextDecoder().decode(s.runtime!).replace("HCLAkPub", "HCLAkBad"),
    );
    await expect(
      verifyHardwareEvidence(
        { ...s.evidence, hcl_report_b64: b64(hcl(s.snp, changed)) },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(AKBindingMismatchError);
  });

  it("rejects a forged quote signature", async () => {
    const s = await scenario("az-snp-vtpm");
    if (s.evidence.profile !== "az-snp-vtpm")
      throw new Error("wrong fixture profile");
    const sig = Buffer.from(s.evidence.tpm_quote.signature_b64, "base64");
    sig[0] ^= 1;
    await expect(
      verifyHardwareEvidence(
        {
          ...s.evidence,
          tpm_quote: { ...s.evidence.tpm_quote, signature_b64: b64(sig) },
        },
        s.release.bundle.jws,
        s.root,
        s.expected,
        options,
      ),
    ).rejects.toBeInstanceOf(TPMQuoteSignatureInvalidError);
  });

  it("rejects swapped or missing PCR values", async () => {
    const s = await scenario("az-snp-vtpm");
    if (s.evidence.profile !== "az-snp-vtpm")
      throw new Error("wrong fixture profile");
    for (const pcrs of [
      ["ff".repeat(32), ...s.evidence.tpm_quote.pcrs_sha256_hex.slice(1)],
      [],
    ]) {
      await expect(
        verifyHardwareEvidence(
          {
            ...s.evidence,
            tpm_quote: { ...s.evidence.tpm_quote, pcrs_sha256_hex: pcrs },
          },
          s.release.bundle.jws,
          s.root,
          s.expected,
          options,
        ),
      ).rejects.toBeInstanceOf(TPMQuotePCRDigestMismatchError);
    }
  });

  it("checks signed PCR selection and caller PCR policy", async () => {
    const s = await scenario("az-snp-vtpm");
    const pcrPolicy = {
      0: ["00".repeat(32)],
      1: ["01".repeat(32)],
      2: ["02".repeat(32)],
    };
    const got = await verifyHardwareEvidence(
      s.evidence,
      s.release.bundle.jws,
      s.root,
      s.expected,
      { ...options, pcrPolicy },
    );
    expect(got.pcrsSha256).toEqual({
      0: pcrPolicy[0][0],
      1: pcrPolicy[1][0],
      2: pcrPolicy[2][0],
    });
    for (const policy of [
      { ...pcrPolicy, 0: ["ff".repeat(32)] },
      { 0: pcrPolicy[0] },
    ]) {
      await expect(
        verifyHardwareEvidence(
          s.evidence,
          s.release.bundle.jws,
          s.root,
          s.expected,
          {
            ...options,
            pcrPolicy: policy,
          },
        ),
      ).rejects.toBeInstanceOf(TPMQuotePCRPolicyMismatchError);
    }
  });

  it("rejects unsupported PCR banks and trailing quote bytes", async () => {
    const s = await scenario("az-snp-vtpm");
    if (s.evidence.profile !== "az-snp-vtpm")
      throw new Error("wrong fixture profile");
    const bank = new Uint8Array(s.message!);
    bank[10 + 64 + 25 + 4 + 1] = 4;
    for (const message of [
      bank,
      Buffer.concat([s.message!, Buffer.from([0])]),
    ]) {
      await expect(
        verifyHardwareEvidence(
          {
            ...s.evidence,
            tpm_quote: { ...s.evidence.tpm_quote, message_b64: b64(message) },
          },
          s.release.bundle.jws,
          s.root,
          s.expected,
          options,
        ),
      ).rejects.toBeInstanceOf(TPMQuoteMalformedError);
    }
  });

  it("snapshots caller challenge bytes across awaits", async () => {
    const s = await scenario();
    const original = new Uint8Array(s.expected);
    const promise = verifyHardwareEvidence(
      s.evidence,
      s.release.bundle.jws,
      s.root,
      s.expected,
      options,
    );
    s.expected.fill(0);
    expect((await promise).reportData).toEqual(original);
  });
});

describe("browser shared conformance fixtures (no bypass)", () => {
  for (const name of ["v1", "v1.delegated", "v1.sigtransform"]) {
    it(`verifies the shared ${name} SNP fixture, including delegated/transformed JWS`, async () => {
      const dir = resolve(__dirname, "../../conformance/fixtures", name);
      const e = JSON.parse(readFileSync(resolve(dir, "envelope.json"), "utf8"));
      const expected = JSON.parse(
        readFileSync(resolve(dir, "expected.json"), "utf8"),
      );
      const root = await crypto.subtle.importKey(
        "spki",
        createPublicKey(
          readFileSync(resolve(dir, "release-root.pub.pem")),
        ).export({ format: "der", type: "spki" }),
        "Ed25519",
        false,
        ["verify"],
      );
      const reportData = Buffer.from(e.snp_report_b64, "base64").subarray(
        0x50,
        0x90,
      );
      const got = await verifyHardwareEvidence(
        {
          ...e,
          type: "hardware-seal-key",
          schema: "tresor.seal-key-evidence/v1",
          profile: "snp",
          report_data_hex: hex(reportData),
        },
        readFileSync(resolve(dir, "bundle.jws"), "utf8").trim(),
        root,
        reportData,
        {
          expectedWorkload: e.workload,
          now: new Date(expected.now),
        },
      );
      expect(got.tlsSpkiSha256).toBe(expected.tls_spki_sha256);
      expect(got.measurement).toBe(expected.measurement);
      expect(got.workloadIdentityTag).toBe(expected.workload_identity_tag);
      expect(got.bundleValidUntil.toISOString()).toBe(
        new Date(expected.bundle_valid_until).toISOString(),
      );
    });
  }

  it("authenticates the shared Azure fixture's silicon and rejects its legacy 32-byte quote for a 64-byte challenge", async () => {
    const dir = resolve(__dirname, "../../conformance/fixtures/v1.az-snp-vtpm");
    const e = JSON.parse(readFileSync(resolve(dir, "envelope.json"), "utf8"));
    const bundleJws = readFileSync(resolve(dir, "bundle.jws"), "utf8").trim();
    const payload = JSON.parse(
      Buffer.from(bundleJws.split(".")[1]!, "base64url").toString(),
    );
    const expected = JSON.parse(
      readFileSync(resolve(dir, "expected.json"), "utf8"),
    );
    const hclReport = Buffer.from(e.hcl_report_b64, "base64");
    const silicon = await verifySilicon(
      hclReport.subarray(32, 1216),
      e.vcek_chain_pem,
      payload.amd_root_ca_pem,
      new Date(expected.now),
    );
    expect(silicon.measurement).toBe(expected.measurement);
    const runtime = JSON.parse(hclReport.subarray(1236).toString());
    const ak = await crypto.subtle.importKey(
      "jwk",
      runtime.keys[0],
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      true,
      ["verify"],
    );
    const root = await crypto.subtle.importKey(
      "spki",
      createPublicKey(
        readFileSync(resolve(dir, "release-root.pub.pem")),
      ).export({ format: "der", type: "spki" }),
      "Ed25519",
      false,
      ["verify"],
    );
    const rd = new Uint8Array(64);
    rd.set(
      await hash(
        Buffer.concat([
          Buffer.from(e.tls_spki_sha256, "hex"),
          Buffer.from(e.workload_identity_tag, "hex"),
        ]),
      ),
    );
    await expect(
      verifyHardwareEvidence(
        {
          ...e,
          type: "hardware-seal-key",
          schema: "tresor.seal-key-evidence/v1",
          profile: "az-snp-vtpm",
          report_data_hex: hex(rd),
          ak_pub_b64: b64(
            new Uint8Array(await crypto.subtle.exportKey("spki", ak)),
          ),
        },
        bundleJws,
        root,
        rd,
        { expectedWorkload: e.workload, now: new Date(expected.now) },
      ),
    ).rejects.toBeInstanceOf(TPMQuoteQualifyingDataMismatchError);
  });
});
