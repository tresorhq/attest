import { createSign } from "node:crypto";
import { describe, expect, it } from "vitest";

import * as node from "../src/index.js";
import * as web from "../src/web/index.js";
import * as errors from "../src/errors.js";
import * as envelope from "../src/envelope.js";
import { verifyBundle } from "../src/web/bundle.js";
import {
  decodeManifestPayload,
  verifyWorkloadManifest,
} from "../src/web/manifest.js";
import { importReleaseRoot } from "../src/web/releaseRoot.js";
import {
  buildChain,
  buildSnpReport,
  envelopeDict,
  setupRelease,
  SPKI_HEX,
} from "./fixtures.js";

describe("additive browser hardware API compatibility", () => {
  it("retains all previous browser exports with their original implementations", () => {
    expect(web.verifyBundle).toBe(verifyBundle);
    expect(web.verifyWorkloadManifest).toBe(verifyWorkloadManifest);
    expect(web.decodeManifestPayload).toBe(decodeManifestPayload);
    expect(web.importReleaseRoot).toBe(importReleaseRoot);
    expect(web.parseEnvelope).toBe(envelope.parseEnvelope);
    expect(web.parseTrustBundle).toBe(envelope.parseTrustBundle);
    expect(web.ENVELOPE_SCHEMA_V1).toBe(envelope.ENVELOPE_SCHEMA_V1);
    expect(web.TRUST_BUNDLE_SCHEMA_V1).toBe(envelope.TRUST_BUNDLE_SCHEMA_V1);
    expect(web.WORKLOAD_MANIFEST_SCHEMA_V1).toBe(
      envelope.WORKLOAD_MANIFEST_SCHEMA_V1,
    );
    const oldErrors = [
      "AttestationError",
      "BundleExpiredError",
      "BundleMalformedError",
      "BundleSignatureError",
      "EnvelopeMalformedError",
      "IdentityTagNotAllowedError",
      "MeasurementNotAllowedError",
      "SchemaMismatchError",
      "WorkloadManifestMalformedError",
      "WorkloadManifestMismatchError",
      "WorkloadManifestSignatureInvalidError",
      "WorkloadManifestTagMismatchError",
    ] as const;
    for (const name of oldErrors) {
      expect(web[name]).toBe(errors[name]);
      expect(node[name]).toBe(errors[name]);
      expect(new node[name]("legacy message").name).toBe(name);
    }
    expect("verifyHardwareEvidence" in node).toBe(false);
  });

  it("keeps legacy SNP's 32-byte binding and synchronous Node result shape", async () => {
    const chain = await buildChain();
    const release = setupRelease(chain);
    const report = buildSnpReport(chain, { tagHex: release.manifest.tagHex });
    const body = report.raw.slice(0, 0x2a0);
    body.fill(0x7a, 0x70, 0x90);
    const signer = createSign("SHA384");
    signer.update(body);
    const signature = signer.sign({
      key: chain.leafPrivateKey,
      dsaEncoding: "ieee-p1363",
    });
    const raw = node.encodeReportSignature(
      body,
      BigInt(`0x${signature.subarray(0, 48).toString("hex")}`),
      BigInt(`0x${signature.subarray(48).toString("hex")}`),
    );
    const wire = envelopeDict(
      chain,
      { ...report, raw },
      {
        tagHex: release.manifest.tagHex,
        manifestJws: release.manifest.jws,
      },
    );
    const parsed = node.parseEnvelope(wire);
    expect(web.parseEnvelope(wire)).toEqual(parsed);
    expect(Object.keys(parsed).sort()).toEqual(
      [
        "issuedAt",
        "maxAgeSeconds",
        "schema",
        "snpReportB64",
        "tlsSpkiSha256",
        "trustBundleUrl",
        "vcekChainPem",
        "workload",
        "workloadIdentityManifestJws",
        "workloadIdentityTag",
      ].sort(),
    );
    const liveSpki = Buffer.from(SPKI_HEX, "hex");
    const verified = node.verify(
      parsed,
      release.bundle.jws,
      release.releaseRootPub,
      liveSpki,
    );
    expect(verified).not.toBeInstanceOf(Promise);
    expect(
      node.verifyEnvelopeJson(
        wire,
        release.bundle.jws,
        release.releaseRootPub,
        liveSpki,
      ),
    ).toEqual(verified);
    expect(Object.keys(verified).sort()).toEqual(
      [
        "tlsSpkiSha256",
        "measurement",
        "workloadIdentityTag",
        "bundleVersion",
        "bundleValidUntil",
        "workloadManifest",
      ].sort(),
    );
    expect(() =>
      node.verify(
        parsed,
        release.bundle.jws,
        release.releaseRootPub,
        Buffer.alloc(32),
      ),
    ).toThrow(node.SPKIMismatchError);
    expect(() =>
      node.verifyEnvelopeJson(
        {
          ...wire,
          schema: "tresor.seal-key-evidence/v1",
          type: "hardware-seal-key",
          profile: "snp",
        },
        release.bundle.jws,
        release.releaseRootPub,
        liveSpki,
      ),
    ).toThrow(node.SchemaMismatchError);
    expect(() =>
      web.parseEnvelope({ ...wire, schema: "tresor.seal-key-evidence/v1" }),
    ).toThrow(web.SchemaMismatchError);
  });
});
