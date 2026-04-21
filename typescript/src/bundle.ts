/**
 * Trust-bundle JWS verification (EdDSA / Ed25519, compact serialisation).
 *
 * Mirrors `tresor-attest/python/src/tresor_attest/_bundle.py`. We do not
 * pull in a full JOSE library: signature verification is one
 * `crypto.verify` call and the structure is trivial.
 */

import {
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

  let header: unknown;
  try {
    header = JSON.parse(b64urlDecodeToString(headerB64));
  } catch (e) {
    throw new BundleMalformedError(
      `JWS header is not JSON: ${(e as Error).message}`,
    );
  }
  if (
    header === null ||
    typeof header !== "object" ||
    (header as Record<string, unknown>)["alg"] !== "EdDSA"
  ) {
    throw new BundleMalformedError(
      `unsupported JWS alg: ${JSON.stringify((header as Record<string, unknown>)["alg"])}`,
    );
  }

  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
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

/** Test helper: produce a JWS compact serialisation of `payload`. */
export function signBundle(
  payload: Record<string, unknown>,
  privateKey: KeyObject,
): string {
  const headerB64 = b64urlEncode(
    Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT" })),
  );
  const payloadB64 = b64urlEncode(Buffer.from(canonicalJson(payload)));
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const sig = cryptoSign(null, signingInput, privateKey);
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
