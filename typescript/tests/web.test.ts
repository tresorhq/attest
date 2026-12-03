/**
 * Tests for the browser-safe `@tresorhq/attest/web` entry. Run under
 * vitest's Node environment, which exposes a WebCrypto-compatible
 * `globalThis.crypto.subtle` with Ed25519 support (Node ≥ 20).
 */

import { describe, expect, it } from "vitest";

import {
  BundleExpiredError,
  BundleMalformedError,
  BundleSignatureError,
  decodeManifestPayload,
  importReleaseRoot,
  TRUST_BUNDLE_SCHEMA_V1,
  verifyBundle,
  verifyWorkloadManifest,
  WorkloadManifestMalformedError,
  WorkloadManifestSignatureInvalidError,
  WorkloadManifestTagMismatchError,
  WORKLOAD_MANIFEST_SCHEMA_V1,
} from "../src/web/index.js";

const subtle = crypto.subtle;
const encoder = new TextEncoder();

function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i]!.toString(16).padStart(2, "0");
  return s;
}

function bytesToB64Url(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]!);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function strToB64Url(s: string): string {
  return bytesToB64Url(encoder.encode(s));
}

async function genReleaseRoot(): Promise<{
  privateKey: CryptoKey;
  publicKeyHex: string;
  publicKeyImported: CryptoKey;
}> {
  const kp = (await subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const publicKeyHex = bytesToHex(raw);
  const publicKeyImported = await importReleaseRoot(publicKeyHex);
  return {
    privateKey: kp.privateKey,
    publicKeyHex,
    publicKeyImported,
  };
}

async function signJws(
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const header = { alg: "EdDSA", typ: "JWT" };
  const headerB64 = strToB64Url(JSON.stringify(header));
  const payloadB64 = strToB64Url(JSON.stringify(payload));
  const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
  const sig = new Uint8Array(
    await subtle.sign("Ed25519", privateKey, signingInput as BufferSource),
  );
  return `${headerB64}.${payloadB64}.${bytesToB64Url(sig)}`;
}

async function sha256Hex(b: Uint8Array): Promise<string> {
  const d = await subtle.digest("SHA-256", b as BufferSource);
  return bytesToHex(new Uint8Array(d));
}

const MEASUREMENT = "ab".repeat(48);
const PLACEHOLDER_TAG = "00".repeat(32);

function bundlePayload(
  overrides: Partial<Record<string, unknown>> = {},
): Record<string, unknown> {
  const now = Date.now();
  return {
    schema: TRUST_BUNDLE_SCHEMA_V1,
    version: 1,
    workload: "router",
    issued_at: new Date(now - 60_000).toISOString(),
    valid_until: new Date(now + 30 * 86_400_000).toISOString(),
    allowed_hw_measurements: [MEASUREMENT],
    allowed_workload_identity_tags: [PLACEHOLDER_TAG],
    min_tcb: { boot_loader: 0, snp: 0, microcode: 0 },
    amd_root_ca_pem: "",
    receipt_jwks: { keys: [] },
    ...overrides,
  };
}

function manifestPayload(
  overrides: Partial<Record<string, unknown>> = {},
): Record<string, unknown> {
  return {
    schema: WORKLOAD_MANIFEST_SCHEMA_V1,
    workload: "orchestrator",
    version: "0.1.0",
    image_digest: "sha256:" + "ad".repeat(32),
    binary_digest: "sha256:" + "be".repeat(32),
    build_metadata: {
      git_commit: "deadbeef",
      build_time: "2026-04-29T00:00:00Z",
    },
    ...overrides,
  };
}

describe("web/importReleaseRoot", () => {
  it("rejects non-32-byte input", async () => {
    await expect(importReleaseRoot("aa".repeat(31))).rejects.toThrow(
      /must be 32 bytes/,
    );
  });

  it("strips comment lines", async () => {
    const { publicKeyHex } = await genReleaseRoot();
    const text = `# comment\n# another\n${publicKeyHex}\n`;
    const key = await importReleaseRoot(text);
    expect(key).toBeDefined();
    expect((key as CryptoKey).type).toBe("public");
  });
});

describe("web/verifyBundle", () => {
  it("happy path", async () => {
    const root = await genReleaseRoot();
    const jws = await signJws(bundlePayload(), root.privateKey);
    const bundle = await verifyBundle(jws, root.publicKeyImported);
    expect(bundle.schema).toBe(TRUST_BUNDLE_SCHEMA_V1);
    expect(bundle.allowedHwMeasurements).toEqual([MEASUREMENT]);
  });

  it("rejects wrong root", async () => {
    const a = await genReleaseRoot();
    const b = await genReleaseRoot();
    const jws = await signJws(bundlePayload(), a.privateKey);
    await expect(verifyBundle(jws, b.publicKeyImported)).rejects.toThrow(
      BundleSignatureError,
    );
  });

  it("rejects tampered payload", async () => {
    const root = await genReleaseRoot();
    const jws = await signJws(bundlePayload(), root.privateKey);
    const parts = jws.split(".");
    parts[1] = parts[1]!.replace(/A/g, "B");
    await expect(
      verifyBundle(parts.join("."), root.publicKeyImported),
    ).rejects.toThrow(BundleSignatureError);
  });

  it("rejects bad segment count", async () => {
    const root = await genReleaseRoot();
    await expect(verifyBundle("a.b", root.publicKeyImported)).rejects.toThrow(
      BundleMalformedError,
    );
  });

  it("rejects expired bundle", async () => {
    const root = await genReleaseRoot();
    const jws = await signJws(
      bundlePayload({
        issued_at: new Date(Date.now() - 10 * 86_400_000).toISOString(),
        valid_until: new Date(Date.now() - 86_400_000).toISOString(),
      }),
      root.privateKey,
    );
    await expect(verifyBundle(jws, root.publicKeyImported)).rejects.toThrow(
      BundleExpiredError,
    );
  });

  it("rejects non-EdDSA alg", async () => {
    const root = await genReleaseRoot();
    const headerB64 = strToB64Url(JSON.stringify({ alg: "HS256" }));
    const payloadB64 = strToB64Url(JSON.stringify(bundlePayload()));
    const jws = `${headerB64}.${payloadB64}.AAAA`;
    await expect(verifyBundle(jws, root.publicKeyImported)).rejects.toThrow(
      BundleMalformedError,
    );
  });

  it("verifies tresor_sigtransform=sha256 (YubiKey-PIV path)", async () => {
    // Mirrors what scripts/signTrustBundle.mjs in tresor-platform
    // produces when --signer=yubikey-piv is used: the protected
    // header carries `crit: ["tresor_sigtransform"]` +
    // `tresor_sigtransform: "sha256"`, and the signed bytes are the
    // SHA-256 digest of the standard JWS signing input (not the
    // input itself), to fit under PIV's hardware input cap.
    const root = await genReleaseRoot();
    const header = {
      alg: "EdDSA",
      typ: "JWT",
      crit: ["tresor_sigtransform"],
      tresor_sigtransform: "sha256",
    };
    const headerB64 = strToB64Url(JSON.stringify(header));
    const payloadB64 = strToB64Url(JSON.stringify(bundlePayload()));
    const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
    const digest = new Uint8Array(
      await subtle.digest("SHA-256", signingInput as BufferSource),
    );
    const sig = new Uint8Array(
      await subtle.sign("Ed25519", root.privateKey, digest as BufferSource),
    );
    const jws = `${headerB64}.${payloadB64}.${bytesToB64Url(sig)}`;
    const bundle = await verifyBundle(jws, root.publicKeyImported);
    expect(bundle.schema).toBe(TRUST_BUNDLE_SCHEMA_V1);
  });

  it("rejects unknown crit parameters", async () => {
    const root = await genReleaseRoot();
    const header = {
      alg: "EdDSA",
      typ: "JWT",
      crit: ["unknown_extension"],
      unknown_extension: "anything",
    };
    const headerB64 = strToB64Url(JSON.stringify(header));
    const payloadB64 = strToB64Url(JSON.stringify(bundlePayload()));
    const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
    const sig = new Uint8Array(
      await subtle.sign(
        "Ed25519",
        root.privateKey,
        signingInput as BufferSource,
      ),
    );
    const jws = `${headerB64}.${payloadB64}.${bytesToB64Url(sig)}`;
    await expect(verifyBundle(jws, root.publicKeyImported)).rejects.toThrow(
      BundleMalformedError,
    );
  });

  it("rejects tresor_sigtransform without crit (downgrade-attack guard)", async () => {
    const root = await genReleaseRoot();
    const header = {
      alg: "EdDSA",
      typ: "JWT",
      tresor_sigtransform: "sha256",
    };
    const headerB64 = strToB64Url(JSON.stringify(header));
    const payloadB64 = strToB64Url(JSON.stringify(bundlePayload()));
    const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
    const digest = new Uint8Array(
      await subtle.digest("SHA-256", signingInput as BufferSource),
    );
    const sig = new Uint8Array(
      await subtle.sign("Ed25519", root.privateKey, digest as BufferSource),
    );
    const jws = `${headerB64}.${payloadB64}.${bytesToB64Url(sig)}`;
    await expect(verifyBundle(jws, root.publicKeyImported)).rejects.toThrow(
      BundleMalformedError,
    );
  });
});

describe("web/verifyWorkloadManifest", () => {
  it("happy path", async () => {
    const root = await genReleaseRoot();
    const jws = await signJws(manifestPayload(), root.privateKey);
    const tag = await sha256Hex(encoder.encode(jws));
    const m = await verifyWorkloadManifest(
      jws,
      tag,
      "orchestrator",
      root.publicKeyImported,
    );
    expect(m.workload).toBe("orchestrator");
    expect(m.version).toBe("0.1.0");
  });

  it("rejects tag mismatch", async () => {
    const root = await genReleaseRoot();
    const jws = await signJws(manifestPayload(), root.privateKey);
    await expect(
      verifyWorkloadManifest(
        jws,
        "00".repeat(32),
        "orchestrator",
        root.publicKeyImported,
      ),
    ).rejects.toThrow(WorkloadManifestTagMismatchError);
  });

  it("rejects wrong root", async () => {
    const a = await genReleaseRoot();
    const b = await genReleaseRoot();
    const jws = await signJws(manifestPayload(), a.privateKey);
    const tag = await sha256Hex(encoder.encode(jws));
    await expect(
      verifyWorkloadManifest(jws, tag, "orchestrator", b.publicKeyImported),
    ).rejects.toThrow(WorkloadManifestSignatureInvalidError);
  });

  it("rejects workload mismatch with envelope", async () => {
    const root = await genReleaseRoot();
    const jws = await signJws(manifestPayload(), root.privateKey);
    const tag = await sha256Hex(encoder.encode(jws));
    await expect(
      verifyWorkloadManifest(jws, tag, "router", root.publicKeyImported),
    ).rejects.toThrow(/orchestrator.*router/);
  });

  it("rejects malformed JWS", async () => {
    const root = await genReleaseRoot();
    await expect(
      verifyWorkloadManifest(
        "not-a-jws",
        "00".repeat(32),
        "orchestrator",
        root.publicKeyImported,
      ),
    ).rejects.toThrow(WorkloadManifestMalformedError);
  });
});

describe("web/decodeManifestPayload", () => {
  it("returns claimed fields without verifying", async () => {
    const root = await genReleaseRoot();
    const jws = await signJws(manifestPayload(), root.privateKey);
    const m = decodeManifestPayload(jws);
    expect(m.workload).toBe("orchestrator");
    expect(m.imageDigest).toMatch(/^sha256:/);
  });

  it("throws on garbage", () => {
    expect(() => decodeManifestPayload("a.b")).toThrow(
      WorkloadManifestMalformedError,
    );
  });
});
