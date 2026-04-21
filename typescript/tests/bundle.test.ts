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
