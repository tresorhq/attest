/**
 * Shared JWS protected-header parsing for the web/browser variant.
 * Mirrors `../jws.ts` but uses WebCrypto (`crypto.subtle.digest`) for
 * the optional `tresor_sigtransform: "sha256"` extension instead of
 * `node:crypto`.
 *
 * See `../jws.ts` for the full rationale; the short version is that
 * YubiKey-PIV-signed bundles sign SHA-256 of the JWS signing input
 * (not the input itself) to fit under PIV's hardware input cap, and
 * any compliant verifier MUST honour the protected-header
 * `tresor_sigtransform` flag (listed in `crit` per RFC 7515 §4.1.11)
 * or it will reject every YubiKey-signed bundle.
 */

import { asciiBytes, b64urlDecodeString } from "./b64url.js";

export const JWS_SIG_TRANSFORM_SHA256 = "sha256";

const KNOWN_CRIT_PARAMS = new Set<string>(["tresor_sigtransform"]);

/**
 * Validate the JWS protected header and return the bytes the signer
 * actually signed. With no `tresor_sigtransform`: standard JWS signing
 * input (ASCII of `headerB64 + "." + payloadB64`). With
 * `tresor_sigtransform: "sha256"`: the 32-byte SHA-256 digest thereof.
 */
export async function parseJwsSigningInput(
  headerB64: string,
  payloadB64: string,
  malformedExc: new (msg: string) => Error,
): Promise<Uint8Array> {
  let headerJson: string;
  try {
    headerJson = b64urlDecodeString(headerB64);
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

  const rawSigningInput = asciiBytes(`${headerB64}.${payloadB64}`);
  const transform = h["tresor_sigtransform"];
  if (transform === undefined) {
    return rawSigningInput;
  }
  if (
    !Array.isArray(crit) ||
    !(crit as unknown[]).includes("tresor_sigtransform")
  ) {
    throw new malformedExc(
      "tresor_sigtransform set but not listed in JWS `crit`",
    );
  }
  if (transform === JWS_SIG_TRANSFORM_SHA256) {
    const digest = await crypto.subtle.digest(
      "SHA-256",
      rawSigningInput as BufferSource,
    );
    return new Uint8Array(digest);
  }
  throw new malformedExc(
    `unsupported tresor_sigtransform: ${JSON.stringify(transform)}`,
  );
}
