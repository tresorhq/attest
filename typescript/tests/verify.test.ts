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
  verify,
} from "../src/index.js";

import {
  buildBundle,
  buildChain,
  buildSnpReport,
  envelopeDict,
  MEASUREMENT_HEX,
  SPKI_HEX,
  TAG_HEX,
} from "./fixtures.js";

const liveSpki = (): Uint8Array => Buffer.from(SPKI_HEX, "hex");

describe("verify (full §9.2)", () => {
  it("happy path", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    const bundle = buildBundle(chain);
    const env = parseEnvelope(envelopeDict(chain, report));
    const tup = verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki());
    expect(tup.tlsSpkiSha256).toBe(SPKI_HEX);
    expect(tup.measurement).toBe(MEASUREMENT_HEX);
    expect(tup.workloadIdentityTag).toBe(TAG_HEX);
  });

  it("rejects SPKI mismatch", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    const bundle = buildBundle(chain);
    const env = parseEnvelope(envelopeDict(chain, report));
    const wrong = Buffer.alloc(32, 0xff);
    expect(() => verify(env, bundle.jws, bundle.releaseRootPubKey, wrong)).toThrow(
      SPKIMismatchError,
    );
  });

  it("rejects measurement not allowlisted", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain, { measurementHex: "ff".repeat(48) });
    const bundle = buildBundle(chain); // allows MEASUREMENT_HEX, not "ff..."
    const raw = envelopeDict(chain, report);
    const env = parseEnvelope(raw);
    expect(() => verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki())).toThrow(
      MeasurementNotAllowedError,
    );
  });

  it("rejects identity tag not allowlisted", async () => {
    const chain = await buildChain();
    // Build report bound to a different tag, then put that tag in the envelope.
    const altTag = "33".repeat(32);
    const report = buildSnpReport(chain, { tagHex: altTag });
    const bundle = buildBundle(chain); // allowlist still has TAG_HEX
    const raw = envelopeDict(chain, report);
    raw["workload_identity_tag"] = altTag;
    const env = parseEnvelope(raw);
    expect(() => verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki())).toThrow(
      IdentityTagNotAllowedError,
    );
  });

  it("rejects TCB below floor", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain, { snpTcb: 1 });
    const bundle = buildBundle(chain, { snpMin: 5 });
    const env = parseEnvelope(envelopeDict(chain, report));
    expect(() => verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki())).toThrow(
      TCBBelowFloorError,
    );
  });

  it("rejects REPORT_DATA mismatch", async () => {
    const chain = await buildChain();
    // Bind report to a different SPKI than the envelope claims.
    const report = buildSnpReport(chain, { spkiHex: "ee".repeat(32) });
    const bundle = buildBundle(chain);
    const env = parseEnvelope(envelopeDict(chain, report));
    expect(() => verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki())).toThrow(
      ReportDataMismatchError,
    );
  });

  it("rejects chain signed by a different root", async () => {
    const chainA = await buildChain();
    const chainB = await buildChain();
    const report = buildSnpReport(chainA);
    // Bundle pins root B, envelope chain comes from chain A.
    const bundle = buildBundle(chainA, { amdRootCaPem: chainB.rootPem });
    const env = parseEnvelope(envelopeDict(chainA, report));
    expect(() => verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki())).toThrow(
      VCEKChainInvalidError,
    );
  });

  it("rejects empty AMD root", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    const bundle = buildBundle(chain, { amdRootCaPem: "" });
    const env = parseEnvelope(envelopeDict(chain, report));
    expect(() => verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki())).toThrow(
      AMDRootMissingError,
    );
  });

  it("skipChainVerify bypasses chain + signature checks", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    const bundle = buildBundle(chain, { amdRootCaPem: "" }); // would fail otherwise
    const env = parseEnvelope(envelopeDict(chain, report));
    const tup = verify(env, bundle.jws, bundle.releaseRootPubKey, liveSpki(), {
      skipChainVerify: true,
    });
    expect(tup.measurement).toBe(MEASUREMENT_HEX);
  });
});
