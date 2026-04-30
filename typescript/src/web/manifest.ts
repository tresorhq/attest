/**
 * Workload-identity-manifest verification (browser variant, WebCrypto
 * Ed25519). Mirrors `../manifest.ts`.
 */

import {
  WORKLOAD_MANIFEST_SCHEMA_V1,
  type WorkloadManifest,
} from "../envelope.js";
import {
  WorkloadManifestMalformedError,
  WorkloadManifestMismatchError,
  WorkloadManifestSignatureInvalidError,
  WorkloadManifestTagMismatchError,
} from "../errors.js";

import {
  asciiBytes,
  b64urlDecode,
  b64urlDecodeString,
  bytesToHex,
} from "./b64url.js";

export async function verifyWorkloadManifest(
  jws: string,
  tagHex: string,
  envelopeWorkload: string,
  releaseRoot: CryptoKey,
): Promise<WorkloadManifest> {
  const parts = jws.trim().split(".");
  if (parts.length !== 3) {
    throw new WorkloadManifestMalformedError(
      `manifest JWS compact form expects 3 segments, got ${parts.length}`,
    );
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  let header: unknown;
  try {
    header = JSON.parse(b64urlDecodeString(headerB64));
  } catch (e) {
    throw new WorkloadManifestMalformedError(
      `manifest JWS header is not JSON: ${(e as Error).message}`,
    );
  }
  if (
    header === null ||
    typeof header !== "object" ||
    (header as Record<string, unknown>)["alg"] !== "EdDSA"
  ) {
    throw new WorkloadManifestMalformedError(
      `unsupported manifest JWS alg: ${JSON.stringify(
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
    throw new WorkloadManifestSignatureInvalidError(
      `manifest signature verification threw: ${(e as Error).message}`,
    );
  }
  if (!ok) {
    throw new WorkloadManifestSignatureInvalidError(
      "workload identity manifest JWS signature did not verify",
    );
  }

  // Tag binding: tag = SHA-256(jws compact bytes).
  const digest = await crypto.subtle.digest(
    "SHA-256",
    asciiBytes(jws) as BufferSource,
  );
  const computed = bytesToHex(new Uint8Array(digest));
  if (computed !== tagHex.toLowerCase()) {
    throw new WorkloadManifestTagMismatchError(
      `workload_identity_tag ${tagHex} != SHA-256(manifest_jws) ${computed}`,
    );
  }

  let payload: unknown;
  try {
    payload = JSON.parse(b64urlDecodeString(payloadB64));
  } catch (e) {
    throw new WorkloadManifestMalformedError(
      `manifest JWS payload is not JSON: ${(e as Error).message}`,
    );
  }
  if (
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    throw new WorkloadManifestMalformedError(
      "manifest payload is not a JSON object",
    );
  }
  const p = payload as Record<string, unknown>;

  const schema = p["schema"];
  if (typeof schema !== "string" || schema !== WORKLOAD_MANIFEST_SCHEMA_V1) {
    throw new WorkloadManifestMalformedError(
      `manifest schema ${JSON.stringify(schema)} != ${WORKLOAD_MANIFEST_SCHEMA_V1}`,
    );
  }

  const requireString = (k: string): string => {
    const v = p[k];
    if (typeof v !== "string" || v.length === 0) {
      throw new WorkloadManifestMalformedError(
        `manifest field ${k}: expected non-empty string`,
      );
    }
    return v;
  };

  const manifest: WorkloadManifest = {
    schema,
    workload: requireString("workload"),
    version: requireString("version"),
    imageDigest: requireString("image_digest"),
    binaryDigest: requireString("binary_digest"),
    buildMetadata:
      typeof p["build_metadata"] === "object" && p["build_metadata"] !== null
        ? (p["build_metadata"] as Record<string, unknown>)
        : {},
  };

  if (manifest.workload !== envelopeWorkload) {
    throw new WorkloadManifestMismatchError(
      `manifest workload ${manifest.workload} != envelope workload ${envelopeWorkload}`,
    );
  }

  return manifest;
}

/**
 * Decode a manifest JWS payload without verifying the signature.
 *
 * Useful for displaying the claimed identity even when WebCrypto Ed25519
 * is unavailable. Callers MUST treat the returned data as untrusted.
 */
export function decodeManifestPayload(jws: string): WorkloadManifest {
  const parts = jws.trim().split(".");
  if (parts.length !== 3) {
    throw new WorkloadManifestMalformedError(
      `manifest JWS compact form expects 3 segments, got ${parts.length}`,
    );
  }
  let payload: unknown;
  try {
    payload = JSON.parse(b64urlDecodeString(parts[1]!));
  } catch (e) {
    throw new WorkloadManifestMalformedError(
      `manifest JWS payload is not JSON: ${(e as Error).message}`,
    );
  }
  if (
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    throw new WorkloadManifestMalformedError(
      "manifest payload is not a JSON object",
    );
  }
  const p = payload as Record<string, unknown>;
  return {
    schema: typeof p["schema"] === "string" ? (p["schema"] as string) : "",
    workload:
      typeof p["workload"] === "string" ? (p["workload"] as string) : "",
    version: typeof p["version"] === "string" ? (p["version"] as string) : "",
    imageDigest:
      typeof p["image_digest"] === "string"
        ? (p["image_digest"] as string)
        : "",
    binaryDigest:
      typeof p["binary_digest"] === "string"
        ? (p["binary_digest"] as string)
        : "",
    buildMetadata:
      typeof p["build_metadata"] === "object" && p["build_metadata"] !== null
        ? (p["build_metadata"] as Record<string, unknown>)
        : {},
  };
}
