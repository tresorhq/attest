/**
 * Trust-bundle JWS verification (browser variant, WebCrypto Ed25519).
 *
 * Mirrors `../bundle.ts` but uses `crypto.subtle.verify("Ed25519", ...)`
 * so it runs in browsers and Node ≥ 20 without `node:crypto`.
 */

import { parseTrustBundle, type TrustBundle } from "../envelope.js";
import {
  BundleExpiredError,
  BundleMalformedError,
  BundleSignatureError,
} from "../errors.js";

import {
  asciiBytes,
  b64urlDecode,
  b64urlDecodeString,
} from "./b64url.js";

const SKEW_MS = 60_000;

export interface VerifyBundleOptions {
  /** Reference time for expiry checks. Defaults to current wall clock. */
  now?: Date;
}

export async function verifyBundle(
  jws: string,
  releaseRoot: CryptoKey,
  opts: VerifyBundleOptions = {},
): Promise<TrustBundle> {
  const parts = jws.trim().split(".");
  if (parts.length !== 3) {
    throw new BundleMalformedError(
      `JWS compact form expects 3 segments, got ${parts.length}`,
    );
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  let header: unknown;
  try {
    header = JSON.parse(b64urlDecodeString(headerB64));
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
      `unsupported JWS alg: ${JSON.stringify(
        (header as Record<string, unknown> | null)?.["alg"],
      )}`,
    );
  }

  const signingInput = asciiBytes(`${headerB64}.${payloadB64}`);
  const signature = b64urlDecode(sigB64);

  let ok: boolean;
  try {
    ok = await crypto.subtle.verify(
      "Ed25519",
      releaseRoot,
      signature as BufferSource,
      signingInput as BufferSource,
    );
  } catch (e) {
    throw new BundleSignatureError(
      `signature verification threw: ${(e as Error).message}`,
    );
  }
  if (!ok) {
    throw new BundleSignatureError("trust bundle JWS signature did not verify");
  }

  let payload: unknown;
  try {
    payload = JSON.parse(b64urlDecodeString(payloadB64));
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
