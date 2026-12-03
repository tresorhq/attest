import { describe, expect, it } from "vitest";

import {
  ENVELOPE_SCHEMA_V1,
  EnvelopeMalformedError,
  parseEnvelope,
  parseTrustBundle,
  SchemaMismatchError,
  TRUST_BUNDLE_SCHEMA_V1,
} from "../src/index.js";

import {
  envelopeDict,
  MEASUREMENT_HEX,
  TAG_HEX,
  buildChain,
  buildSnpReport,
} from "./fixtures.js";

describe("parseEnvelope", () => {
  it("round-trips a well-formed envelope", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    const env = parseEnvelope(envelopeDict(chain, report));
    expect(env.schema).toBe(ENVELOPE_SCHEMA_V1);
    expect(env.workload).toBe("router");
  });

  it("lowercases hex fields", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    const raw = envelopeDict(chain, report);
    raw["tls_spki_sha256"] = (raw["tls_spki_sha256"] as string).toUpperCase();
    raw["workload_identity_tag"] = (
      raw["workload_identity_tag"] as string
    ).toUpperCase();
    const env = parseEnvelope(raw);
    expect(env.tlsSpkiSha256).toBe("11".repeat(32));
    expect(env.workloadIdentityTag).toBe("22".repeat(32));
  });

  it("rejects wrong schema", () => {
    expect(() =>
      parseEnvelope({
        schema: "tresor.attestation/v999",
        workload: "router",
        snp_report_b64: "",
        vcek_chain_pem: "",
        tls_spki_sha256: "",
        workload_identity_tag: "",
        workload_identity_manifest_jws: "",
        trust_bundle_url: "",
        issued_at: "",
        max_age_seconds: 0,
      }),
    ).toThrow(SchemaMismatchError);
  });

  it("rejects missing field", () => {
    expect(() => parseEnvelope({ schema: ENVELOPE_SCHEMA_V1 })).toThrow(
      EnvelopeMalformedError,
    );
  });

  it("rejects non-object input", () => {
    expect(() => parseEnvelope(null)).toThrow(EnvelopeMalformedError);
    expect(() => parseEnvelope([1, 2, 3])).toThrow(EnvelopeMalformedError);
  });
});

describe("parseTrustBundle", () => {
  it("rejects wrong schema", () => {
    expect(() =>
      parseTrustBundle({
        schema: "wrong",
        version: 1,
        workload: "router",
        issued_at: "2026-01-01T00:00:00Z",
        valid_until: "2026-12-31T00:00:00Z",
        allowed_hw_measurements: [],
        allowed_workload_identity_tags: [],
        min_tcb: { boot_loader: 0, snp: 0, microcode: 0 },
      }),
    ).toThrow(SchemaMismatchError);
  });

  it("parses a valid payload", () => {
    const bundle = parseTrustBundle({
      schema: TRUST_BUNDLE_SCHEMA_V1,
      version: 7,
      workload: "router",
      issued_at: "2026-01-01T00:00:00Z",
      valid_until: "2026-12-31T00:00:00Z",
      allowed_hw_measurements: [MEASUREMENT_HEX],
      allowed_workload_identity_tags: [TAG_HEX],
      min_tcb: { boot_loader: 1, snp: 5, microcode: 100 },
    });
    expect(bundle.version).toBe(7);
    expect(bundle.allowedHwMeasurements).toEqual([MEASUREMENT_HEX]);
    expect(bundle.minTcb.snp).toBe(5);
  });
});
