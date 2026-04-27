/**
 * Workload-identity-manifest verification (spec §6 step 7).
 *
 * Mirrors `attest (Python)/_manifest.py` and
 * `attest/go/attest/verifyWorkloadIdentityManifest`.
 */

import {
  createHash,
  type KeyObject,
  verify as cryptoVerify,
} from "node:crypto";

import {
  WORKLOAD_MANIFEST_SCHEMA_V1,
  type WorkloadManifest,
} from "./envelope.js";
import {
  WorkloadManifestMalformedError,
  WorkloadManifestMismatchError,
  WorkloadManifestSignatureInvalidError,
  WorkloadManifestTagMismatchError,
} from "./errors.js";

export function verifyWorkloadManifest(
  jws: string,
  tagHex: string,
  envelopeWorkload: string,
  releaseRootPubKey: KeyObject,
): WorkloadManifest {
  const parts = jws.trim().split(".");
  if (parts.length !== 3) {
    throw new WorkloadManifestMalformedError(
      `manifest JWS compact form expects 3 segments, got ${parts.length}`,
    );
  }
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  let header: unknown;
  try {
    header = JSON.parse(b64urlDecodeToString(headerB64));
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
      `unsupported manifest JWS alg: ${JSON.stringify((header as Record<string, unknown>)["alg"])}`,
    );
  }

  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, "ascii");
  const signature = b64urlDecode(sigB64);
  const ok = cryptoVerify(null, signingInput, releaseRootPubKey, signature);
  if (!ok) {
    throw new WorkloadManifestSignatureInvalidError(
      "workload identity manifest JWS signature did not verify",
    );
  }

  // Tag binding: tag = SHA-256(jws compact bytes).
  const computed = createHash("sha256")
    .update(Buffer.from(jws, "ascii"))
    .digest("hex");
  if (computed !== tagHex.toLowerCase()) {
    throw new WorkloadManifestTagMismatchError(
      `workload_identity_tag ${tagHex} != SHA-256(manifest_jws) ${computed}`,
    );
  }

  let payload: unknown;
  try {
    payload = JSON.parse(b64urlDecodeToString(payloadB64));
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

function b64urlDecode(s: string): Buffer {
  const pad = "=".repeat((4 - (s.length % 4)) % 4);
  return Buffer.from(s + pad, "base64url");
}

function b64urlDecodeToString(s: string): string {
  return b64urlDecode(s).toString("utf8");
}
