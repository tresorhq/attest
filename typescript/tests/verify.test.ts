import { generateKeyPairSync } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  AMDRootMissingError,
  IdentityTagNotAllowedError,
  MeasurementNotAllowedError,
  parseEnvelope,
  ReportDataMismatchError,
  SPKIMismatchError,
  TCBBelowFloorError,
  VCEKChainInvalidError,
  WorkloadManifestMismatchError,
  WorkloadManifestSignatureInvalidError,
  WorkloadManifestTagMismatchError,
  verify,
} from "../src/index.js";

import {
  buildBundle,
  buildChain,
  buildManifest,
  buildSnpReport,
  envelopeDict,
  MEASUREMENT_HEX,
  setupRelease,
  SPKI_HEX,
} from "./fixtures.js";

const liveSpki = (): Uint8Array => Buffer.from(SPKI_HEX, "hex");

describe("verify (full §9.2)", () => {
  it("happy path", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain);
    const report = buildSnpReport(chain, { tagHex: manifest.tagHex });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    const tup = verify(env, bundle.jws, releaseRootPub, liveSpki());
    expect(tup.tlsSpkiSha256).toBe(SPKI_HEX);
    expect(tup.measurement).toBe(MEASUREMENT_HEX);
    expect(tup.workloadIdentityTag).toBe(manifest.tagHex);
    expect(tup.workloadManifest.workload).toBe("router");
    expect(tup.workloadManifest.version).toBe("v1.42.3");
  });

  it("rejects SPKI mismatch", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain);
    const report = buildSnpReport(chain, { tagHex: manifest.tagHex });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    const wrong = Buffer.alloc(32, 0xff);
    expect(() => verify(env, bundle.jws, releaseRootPub, wrong)).toThrow(
      SPKIMismatchError,
    );
  });

  it("rejects measurement not allowlisted", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain);
    const report = buildSnpReport(chain, {
      tagHex: manifest.tagHex,
      measurementHex: "ff".repeat(48),
    });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      MeasurementNotAllowedError,
    );
  });

  it("rejects identity tag not allowlisted", async () => {
    const chain = await buildChain();
    const { bundle, releaseRootPub, releaseRootPriv } = setupRelease(chain);
    // Build a second manifest under the same release root; bundle still
    // allowlists the original tag, so this alt tag is not on the list.
    const altManifest = buildManifest(releaseRootPriv, { version: "v9.9.9" });
    const report = buildSnpReport(chain, { tagHex: altManifest.tagHex });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: altManifest.tagHex,
        manifestJws: altManifest.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      IdentityTagNotAllowedError,
    );
  });

  it("rejects TCB below floor", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain, {
      snpMin: 5,
    });
    const report = buildSnpReport(chain, {
      tagHex: manifest.tagHex,
      snpTcb: 1,
    });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      TCBBelowFloorError,
    );
  });

  it("rejects REPORT_DATA mismatch", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain);
    const report = buildSnpReport(chain, {
      tagHex: manifest.tagHex,
      spkiHex: "ee".repeat(32),
    });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      ReportDataMismatchError,
    );
  });

  it("rejects chain signed by a different root", async () => {
    const chainA = await buildChain();
    const chainB = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chainA, {
      amdRootCaPem: chainB.rootPem,
    });
    const report = buildSnpReport(chainA, { tagHex: manifest.tagHex });
    const env = parseEnvelope(
      envelopeDict(chainA, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      VCEKChainInvalidError,
    );
  });

  it("rejects empty AMD root", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain, {
      amdRootCaPem: "",
    });
    const report = buildSnpReport(chain, { tagHex: manifest.tagHex });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      AMDRootMissingError,
    );
  });

  it("skipChainVerify bypasses chain + signature checks", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain, {
      amdRootCaPem: "",
    });
    const report = buildSnpReport(chain, { tagHex: manifest.tagHex });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: manifest.tagHex,
        manifestJws: manifest.jws,
      }),
    );
    const tup = verify(env, bundle.jws, releaseRootPub, liveSpki(), {
      skipChainVerify: true,
    });
    expect(tup.measurement).toBe(MEASUREMENT_HEX);
  });

  it("rejects workload manifest signed under wrong key", async () => {
    const chain = await buildChain();
    const { privateKey: bogusPriv } = generateKeyPairSync("ed25519");
    const bogus = buildManifest(bogusPriv);
    const { bundle, releaseRootPub } = setupRelease(chain, {
      tagHex: bogus.tagHex,
    });
    const report = buildSnpReport(chain, { tagHex: bogus.tagHex });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: bogus.tagHex,
        manifestJws: bogus.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      WorkloadManifestSignatureInvalidError,
    );
  });

  it("rejects workload manifest tag mismatch", async () => {
    const chain = await buildChain();
    const { bundle, manifest, releaseRootPub } = setupRelease(chain, {
      tagHex: "ee".repeat(32),
    });
    // Tag claimed everywhere is "ee..." but jws is for the real tagHex,
    // so SHA-256(jws) != claimed tag.
    const fakeTag = "ee".repeat(32);
    const report = buildSnpReport(chain, { tagHex: fakeTag });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: fakeTag,
        manifestJws: manifest.jws,
      }),
    );
    expect(() => verify(env, bundle.jws, releaseRootPub, liveSpki())).toThrow(
      WorkloadManifestTagMismatchError,
    );
  });

  it("rejects workload manifest workload mismatch", async () => {
    const chain = await buildChain();
    const { releaseRootPub, releaseRootPriv } = setupRelease(chain);
    const other = buildManifest(releaseRootPriv, { workload: "orchestrator" });
    const bundle2 = buildBundle(chain, {
      tagHex: other.tagHex,
      releaseRootPriv,
      releaseRootPub,
    });
    const report = buildSnpReport(chain, { tagHex: other.tagHex });
    const env = parseEnvelope(
      envelopeDict(chain, report, {
        tagHex: other.tagHex,
        manifestJws: other.jws,
      }),
    );
    expect(() => verify(env, bundle2.jws, releaseRootPub, liveSpki())).toThrow(
      WorkloadManifestMismatchError,
    );
  });

  it("accepts a bundle whose amd_root_ca_pem concatenates several roots", async () => {
    // Dual-fleet migration: bundle lists Milan ARK + Genoa ARK + Turin
    // ARK so chains rooted at any of them verify. Verifier must pick
    // the matching root by issuer/subject, not require a single root.
    const real = await buildChain();
    const other = await buildChain({ rootCn: "Other Gen ARK" }); // stand-in for "another CPU gen ARK"

    for (const [label, multiPem] of [
      ["real_then_other", real.rootPem + other.rootPem],
      ["other_then_real", other.rootPem + real.rootPem],
    ] as const) {
      const { bundle, manifest, releaseRootPub } = setupRelease(real, {
        amdRootCaPem: multiPem,
      });
      const report = buildSnpReport(real, { tagHex: manifest.tagHex });
      const env = parseEnvelope(
        envelopeDict(real, report, {
          tagHex: manifest.tagHex,
          manifestJws: manifest.jws,
        }),
      );
      const tup = verify(env, bundle.jws, releaseRootPub, liveSpki());
      expect(tup.measurement, label).toBeTruthy();
    }
  });
});
