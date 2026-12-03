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

const CONFORMANCE_ROOT = resolve(
  __dirname,
  "..",
  "..",
  "conformance",
  "fixtures",
);

const FIXTURE_SETS: Array<{ id: string; dir: string }> = [
  { id: "v1", dir: join(CONFORMANCE_ROOT, "v1") },
  { id: "v1.delegated", dir: join(CONFORMANCE_ROOT, "v1.delegated") },
  { id: "v1.sigtransform", dir: join(CONFORMANCE_ROOT, "v1.sigtransform") },
];

describe("conformance v1", () => {
  for (const { id, dir } of FIXTURE_SETS) {
    const present = existsSync(dir);
    it.runIf(present)(`verifies the shared fixture bundle (${id})`, () => {
      const envelopeRaw = JSON.parse(
        readFileSync(join(dir, "envelope.json"), "utf8"),
      );
      const bundleJws = readFileSync(join(dir, "bundle.jws"), "utf8").trim();
      const releaseRootPub = createPublicKey({
        key: readFileSync(join(dir, "release-root.pub.pem")),
        format: "pem",
      });
      const liveTlsSpki = readFileSync(join(dir, "live_tls_spki.bin"));
      const expected = JSON.parse(
        readFileSync(join(dir, "expected.json"), "utf8"),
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
  }
});
