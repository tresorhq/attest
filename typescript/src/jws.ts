/**
 * Shared JWS protected-header parsing for trust bundle and manifest.
 *
 * Both `bundle.ts` (trust-bundle JWS) and `manifest.ts`
 * (workload-identity manifest JWS) sign data the same way: EdDSA over
 * the standard JWS signing input (`headerB64 + "." + payloadB64`,
 * ASCII).
 *
 * Tresor extends the standard JWS protected header with one optional
 * parameter, `tresor_sigtransform`, used by YubiKey-PIV-signed bundles
 * to work around the device's ~2019-byte hardware input cap. When set,
 * the parameter MUST also appear in `crit` (RFC 7515 §4.1.11) so
 * verifiers that don't understand it reject the JWS instead of
 * accepting a forged signature.
 *
 * Currently the only defined transform is `"sha256"`: signing input is
 * `SHA-256(headerB64 + "." + payloadB64)`, 32 bytes.
 */

import { createHash } from "node:crypto";

export const JWS_SIG_TRANSFORM_SHA256 = "sha256";

// Whitelist of `crit` names this verifier understands. RFC 7515
// §4.1.11 requires that any name in `crit` not understood by the
// verifier MUST cause the JWS to be rejected.
const KNOWN_CRIT_PARAMS = new Set<string>(["tresor_sigtransform"]);

/**
 * Validate the JWS protected header and return the bytes the signer
 * actually signed.
 *
 * @param headerB64    First segment of the compact JWS (base64url).
 * @param payloadB64   Second segment.
 * @param malformedExc Constructor for the exception raised on any
 *                     header / crit / sigtransform validation failure.
 *                     Bundle vs. manifest paths pass their own classes
 *                     so the user-facing error type stays meaningful.
 *
 * @returns Bytes that the signer's Ed25519 key signed. Standard JWS:
 *          ASCII of `headerB64 + "." + payloadB64`. With
 *          `tresor_sigtransform: "sha256"`: 32-byte SHA-256 digest of
 *          that string.
 */
export function parseJwsSigningInput(
  headerB64: string,
  payloadB64: string,
  malformedExc: new (msg: string) => Error,
): Buffer {
  let headerJson: string;
  try {
    headerJson = b64urlDecodeToString(headerB64);
  } catch (e) {
    throw new malformedExc(`JWS header base64: ${(e as Error).message}`);
  }
  let header: unknown;
  try {
    header = JSON.parse(headerJson);
  } catch (e) {
    throw new malformedExc(`JWS header is not JSON: ${(e as Error).message}`);
  }
  if (header === null || typeof header !== "object" || Array.isArray(header)) {
    throw new malformedExc("JWS header is not a JSON object");
  }
  const h = header as Record<string, unknown>;
  if (h["alg"] !== "EdDSA") {
    throw new malformedExc(`unsupported JWS alg: ${JSON.stringify(h["alg"])}`);
  }

  const crit = h["crit"];
  if (crit !== undefined) {
    if (!Array.isArray(crit) || !crit.every((c) => typeof c === "string")) {
      throw new malformedExc("JWS `crit` must be an array of strings");
    }
    for (const name of crit as string[]) {
      // RFC 7515 §4.1.11: every name in `crit` must (a) be understood
      // by the verifier and (b) appear as a key in the protected
      // header.
      if (!KNOWN_CRIT_PARAMS.has(name)) {
        throw new malformedExc(`unknown JWS crit parameter: ${name}`);
      }
      if (!Object.prototype.hasOwnProperty.call(h, name)) {
        throw new malformedExc(
          `JWS crit names ${name} but header has no such field`,
        );
      }
    }
  }

  const rawSigningInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const transform = h["tresor_sigtransform"];
  if (transform === undefined) {
    return rawSigningInput;
  }
  // If the producer set tresor_sigtransform, it MUST also list it in
  // crit — otherwise a stripped-crit attacker could downgrade us.
  if (
    !Array.isArray(crit) ||
    !(crit as unknown[]).includes("tresor_sigtransform")
  ) {
    throw new malformedExc(
      "tresor_sigtransform set but not listed in JWS `crit`",
    );
  }
  if (transform === JWS_SIG_TRANSFORM_SHA256) {
    return createHash("sha256").update(rawSigningInput).digest();
  }
  throw new malformedExc(
    `unsupported tresor_sigtransform: ${JSON.stringify(transform)}`,
  );
}

function b64urlDecodeToString(s: string): string {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  return Buffer.from(s + pad, "base64url").toString("utf8");
}
