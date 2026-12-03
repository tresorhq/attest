/**
 * Trust-bundle JWS verification (EdDSA / Ed25519, compact serialisation).
 *
 * Mirrors `attest (Python)/_bundle.py`. We do not
 * pull in a full JOSE library: signature verification is one
 * `crypto.verify` call and the structure is trivial.
 */

import {
  createHash,
  type KeyObject,
  verify as cryptoVerify,
  sign as cryptoSign,
} from "node:crypto";

import { parseTrustBundle, type TrustBundle } from "./envelope.js";
import {
  BundleExpiredError,
  BundleMalformedError,
  BundleSignatureError,
} from "./errors.js";
import { parseJwsSigningInput } from "./jws.js";

const SKEW_MS = 60_000;

export interface VerifyBundleOptions {
  /** Reference time for expiry checks. Defaults to current wall clock. */
  now?: Date;
}

export function verifyBundle(
  jws: string,
  releaseRootPubKey: KeyObject,
  opts: VerifyBundleOptions = {},
): TrustBundle {
  const parts = jws.trim().split(".");
  if (parts.length !== 3) {
    throw new BundleMalformedError(
      `JWS compact form expects 3 segments, got ${parts.length}`,
    );
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  const signingInput = parseJwsSigningInput(
    headerB64,
    payloadB64,
    BundleMalformedError,
  );
  const signature = b64urlDecode(sigB64);

  // Ed25519: cryptoVerify with `null` algo and an Ed25519 key.
  const ok = cryptoVerify(null, signingInput, releaseRootPubKey, signature);
  if (!ok) {
    throw new BundleSignatureError("trust bundle JWS signature did not verify");
  }

  let payload: unknown;
  try {
    payload = JSON.parse(b64urlDecodeToString(payloadB64));
  } catch (e) {
    throw new BundleMalformedError(
      `JWS payload is not JSON: ${(e as Error).message}`,
    );
  }

  const bundle = parseTrustBundle(payload);
  const now = opts.now ?? new Date();
  if (bundle.validUntil.getTime() < now.getTime() - SKEW_MS) {
    throw new BundleExpiredError(
      `trust bundle expired at ${bundle.validUntil.toISOString()} (now ${now.toISOString()})`,
    );
  }
  if (bundle.issuedAt.getTime() > now.getTime() + SKEW_MS) {
    throw new BundleExpiredError(
      `trust bundle issued in the future at ${bundle.issuedAt.toISOString()} (now ${now.toISOString()})`,
    );
  }
  return bundle;
}

/**
 * Test helper: produce a JWS compact serialisation of `payload`.
 *
 * If `opts.sigTransform === "sha256"`, the protected header carries
 * the `tresor_sigtransform` extension (and `crit`) and the bytes
 * actually signed are SHA-256 of the standard JWS signing input. This
 * mirrors what the YubiKey-PIV signer in tresor-platform produces.
 */
export function signBundle(
  payload: Record<string, unknown>,
  privateKey: KeyObject,
  opts: { sigTransform?: "sha256" } = {},
): string {
  const baseHeader: Record<string, unknown> = { alg: "EdDSA", typ: "JWT" };
  if (opts.sigTransform === "sha256") {
    baseHeader["crit"] = ["tresor_sigtransform"];
    baseHeader["tresor_sigtransform"] = "sha256";
  }
  const headerB64 = b64urlEncode(Buffer.from(JSON.stringify(baseHeader)));
  const payloadB64 = b64urlEncode(Buffer.from(canonicalJson(payload)));
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const toSign =
    opts.sigTransform === "sha256"
      ? createHash("sha256").update(signingInput).digest()
      : signingInput;
  const sig = cryptoSign(null, toSign, privateKey);
  return `${headerB64}.${payloadB64}.${b64urlEncode(sig)}`;
}

function canonicalJson(v: unknown): string {
  // Sort keys recursively for stable signing.
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  const keys = Object.keys(v as Record<string, unknown>).sort();
  const parts = keys.map(
    (k) =>
      `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`,
  );
  return `{${parts.join(",")}}`;
}

function b64urlDecode(s: string): Buffer {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  return Buffer.from(s + pad, "base64url");
}

function b64urlDecodeToString(s: string): string {
  return b64urlDecode(s).toString("utf8");
}

function b64urlEncode(b: Buffer): string {
  return b.toString("base64url");
}
