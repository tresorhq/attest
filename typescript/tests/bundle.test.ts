import { generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  BundleExpiredError,
  BundleMalformedError,
  BundleSignatureError,
  SchemaMismatchError,
  signBundle,
  verifyBundle,
} from "../src/index.js";

import {
  buildBundle,
  buildChain,
  MEASUREMENT_HEX,
  TAG_HEX,
} from "./fixtures.js";

describe("verifyBundle", () => {
  it("happy path", async () => {
    const chain = await buildChain();
    const b = buildBundle(chain);
    const bundle = verifyBundle(b.jws, b.releaseRootPubKey);
    expect(bundle.version).toBe(1);
    expect(bundle.allowedHwMeasurements).toEqual([MEASUREMENT_HEX]);
    expect(bundle.allowedWorkloadIdentityTags).toEqual([TAG_HEX]);
  });

  it("rejects wrong root", async () => {
    const chain = await buildChain();
    const b = buildBundle(chain);
    const otherRoot = generateKeyPairSync("ed25519").publicKey;
    expect(() => verifyBundle(b.jws, otherRoot)).toThrow(BundleSignatureError);
  });

  it("rejects tampered payload", async () => {
    const chain = await buildChain();
    const b = buildBundle(chain);
    const parts = b.jws.split(".");
    parts[1] = parts[1]!.replace(/A/g, "B"); // flip a payload b64 char
    expect(() => verifyBundle(parts.join("."), b.releaseRootPubKey)).toThrow(
      BundleSignatureError,
    );
  });

  it("rejects bad segment count", async () => {
    const chain = await buildChain();
    const b = buildBundle(chain);
    expect(() => verifyBundle("a.b", b.releaseRootPubKey)).toThrow(
      BundleMalformedError,
    );
  });

  it("rejects non-EdDSA alg", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    // Manually craft a JWS with alg=HS256 in header.
    const header = Buffer.from(
      JSON.stringify({ alg: "HS256", typ: "JWT" }),
    ).toString("base64url");
    const payload = Buffer.from(
      JSON.stringify({ schema: "tresor.trust-bundle/v1" }),
    ).toString("base64url");
    const sig = "AAAA";
    expect(() =>
      verifyBundle(`${header}.${payload}.${sig}`, publicKey),
    ).toThrow(BundleMalformedError);
    void privateKey;
  });

  it("rejects expired bundle", async () => {
    const chain = await buildChain();
    const b = buildBundle(chain, {
      issuedOffsetMs: -10 * 86_400_000,
      validDays: 1,
    });
    // Reference time well past validUntil.
    const future = new Date(Date.now() + 365 * 86_400_000);
    expect(() =>
      verifyBundle(b.jws, b.releaseRootPubKey, { now: future }),
    ).toThrow(BundleExpiredError);
  });

  it("rejects wrong schema", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const jws = signBundle({ schema: "wrong" }, privateKey);
    expect(() => verifyBundle(jws, publicKey)).toThrow(SchemaMismatchError);
  });
});

// ── tresor_sigtransform JWS extension (spec §8b) ──────────────────────

import { createHash } from "node:crypto";
import { sign as cryptoSign, type KeyObject } from "node:crypto";

function craftJws(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: KeyObject,
  prehash: boolean,
): string {
  const headerB64 = Buffer.from(JSON.stringify(header)).toString("base64url");
  const payloadB64 = Buffer.from(
    JSON.stringify(payload, Object.keys(payload).sort()),
  ).toString("base64url");
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const toSign = prehash
    ? createHash("sha256").update(signingInput).digest()
    : signingInput;
  const sig = cryptoSign(null, toSign, privateKey).toString("base64url");
  return `${headerB64}.${payloadB64}.${sig}`;
}

function goodPayload(rootPem: string): Record<string, unknown> {
  return {
    schema: "tresor.trust-bundle/v1",
    version: 1,
    workload: "router",
    issued_at: "2026-01-01T00:00:00Z",
    valid_until: "2099-01-01T00:00:00Z",
    allowed_hw_measurements: [],
    allowed_workload_identity_tags: [],
    min_tcb: { boot_loader: 0, snp: 0, microcode: 0 },
    amd_root_ca_pem: rootPem,
  };
}

describe("verifyBundle: tresor_sigtransform", () => {
  it("accepts sha256 sigtransform (happy path)", async () => {
    const chain = await buildChain();
    const b = buildBundle(chain, { sigTransform: "sha256" });
    const bundle = verifyBundle(b.jws, b.releaseRootPubKey);
    expect(bundle.version).toBe(1);
  });

  it("rejects sigtransform set without crit", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const chain = await buildChain();
    const jws = craftJws(
      { alg: "EdDSA", typ: "JWT", tresor_sigtransform: "sha256" },
      goodPayload(chain.rootPem),
      privateKey,
      true,
    );
    expect(() => verifyBundle(jws, publicKey)).toThrow(BundleMalformedError);
  });

  it("rejects unknown crit param", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const chain = await buildChain();
    const jws = craftJws(
      { alg: "EdDSA", typ: "JWT", crit: ["x-unknown"], "x-unknown": 1 },
      goodPayload(chain.rootPem),
      privateKey,
      false,
    );
    expect(() => verifyBundle(jws, publicKey)).toThrow(BundleMalformedError);
  });

  it("rejects crit naming missing header field", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const chain = await buildChain();
    const jws = craftJws(
      { alg: "EdDSA", typ: "JWT", crit: ["tresor_sigtransform"] },
      goodPayload(chain.rootPem),
      privateKey,
      false,
    );
    expect(() => verifyBundle(jws, publicKey)).toThrow(BundleMalformedError);
  });

  it("rejects unknown sigtransform value", async () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const chain = await buildChain();
    const jws = craftJws(
      {
        alg: "EdDSA",
        typ: "JWT",
        crit: ["tresor_sigtransform"],
        tresor_sigtransform: "sha512",
      },
      goodPayload(chain.rootPem),
      privateKey,
      false,
    );
    expect(() => verifyBundle(jws, publicKey)).toThrow(BundleMalformedError);
  });
});
