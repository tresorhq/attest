/**
 * Cross-SDK conformance test for the v1.az-snp-vtpm schema.
 *
 * Loads the byte-identical fixtures committed at
 * `<repo-root>/conformance/fixtures/v1.az-snp-vtpm` and verifies them
 * with the TypeScript SDK. SKIPS cleanly if the fixture has not yet
 * been captured from a live Azure CVM deployment.
 */

import { existsSync, readFileSync } from "node:fs";
import { createPublicKey } from "node:crypto";
import { join, resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { parseEnvelopeAzVTPM, verifyAzVTPM } from "../src/index.js";

const CONFORMANCE_DIR = resolve(
  __dirname,
  "..",
  "..",
  "conformance",
  "fixtures",
  "v1.az-snp-vtpm",
);

const REQUIRED = [
  "envelope.json",
  "bundle.jws",
  "release-root.pub.pem",
  "live_tls_spki.bin",
  "expected.json",
];
const conformancePresent = REQUIRED.every((f) =>
  existsSync(join(CONFORMANCE_DIR, f)),
);

describe.runIf(conformancePresent)("conformance v1.az-snp-vtpm", () => {
  it("verifies the shared fixture bundle", () => {
    const envelopeRaw = JSON.parse(
      readFileSync(join(CONFORMANCE_DIR, "envelope.json"), "utf8"),
    );
    const bundleJws = readFileSync(
      join(CONFORMANCE_DIR, "bundle.jws"),
      "utf8",
    ).trim();
    const releaseRootPub = createPublicKey({
      key: readFileSync(join(CONFORMANCE_DIR, "release-root.pub.pem")),
      format: "pem",
    });
    const liveTlsSpki = readFileSync(
      join(CONFORMANCE_DIR, "live_tls_spki.bin"),
    );
    const expected = JSON.parse(
      readFileSync(join(CONFORMANCE_DIR, "expected.json"), "utf8"),
    );

    const envelope = parseEnvelopeAzVTPM(envelopeRaw);
    const got = verifyAzVTPM(envelope, bundleJws, releaseRootPub, liveTlsSpki, {
      now: new Date(expected.now),
    });

    expect(got.tlsSpkiSha256).toBe(expected.tls_spki_sha256);
    expect(got.measurement).toBe(expected.measurement);
    expect(got.workloadIdentityTag).toBe(expected.workload_identity_tag);
    expect(got.bundleVersion).toBe(expected.bundle_version);
    expect(got.workloadManifest.version).toBe(
      expected.workload_manifest_version,
    );
    expect(got.workloadManifest.workload).toBe(
      expected.workload_manifest_workload,
    );
  });
});
