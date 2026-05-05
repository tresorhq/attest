/**
 * Cross-SDK conformance test.
 *
 * Loads the byte-identical fixtures committed at
 * `<repo-root>/conformance/fixtures/v1` and verifies them with the
 * TypeScript SDK. The Go and Python SDKs run an analogous test on
 * the same bytes; if any of the three diverges from spec §9.2 its
 * conformance test fails.
 */

import { existsSync, readFileSync } from "node:fs";
import { createPublicKey } from "node:crypto";
import { join, resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { parseEnvelope, verify } from "../src/index.js";

const CONFORMANCE_DIR = resolve(
  __dirname,
  "..",
  "..",
  "conformance",
  "fixtures",
  "v1",
);

const conformancePresent = existsSync(CONFORMANCE_DIR);

describe.runIf(conformancePresent)("conformance v1", () => {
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

    const envelope = parseEnvelope(envelopeRaw);
    const got = verify(envelope, bundleJws, releaseRootPub, liveTlsSpki, {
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
