import { X509Certificate } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  SNPParseError,
  SNPReportSignatureError,
  snpMeasurement,
  snpReportData,
  snpReportedTcb,
  verifyReportSignature,
} from "../src/index.js";

import { MEASUREMENT_HEX, buildChain, buildSnpReport } from "./fixtures.js";

describe("snp", () => {
  it("extracts measurement, report_data, reported_tcb", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    expect(snpMeasurement(report.raw)).toBe(MEASUREMENT_HEX);
    expect(
      Buffer.from(snpReportData(report.raw)).slice(0, 32).toString("hex"),
    ).toBe(Buffer.from(report.reportData32).toString("hex"));
    const tcb = snpReportedTcb(report.raw);
    expect(tcb.bootLoader).toBe(1);
    expect(tcb.snp).toBe(5);
    expect(tcb.microcode).toBe(100);
  });

  it("rejects truncated report", () => {
    expect(() => snpMeasurement(new Uint8Array(0x50))).toThrow(SNPParseError);
  });

  it("verifies signature over a freshly-built report", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    // Pick the leaf (non-CA) cert.
    const blocks = chain.chainPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
    )!;
    const leaf = new X509Certificate(blocks[0]!);
    expect(() => verifyReportSignature(report.raw, leaf)).not.toThrow();
  });

  it("rejects a tampered report body", async () => {
    const chain = await buildChain();
    const report = buildSnpReport(chain);
    const blocks = chain.chainPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
    )!;
    const leaf = new X509Certificate(blocks[0]!);
    const tampered = Buffer.from(report.raw);
    tampered[0x90] ^= 0xff; // flip a measurement byte
    expect(() => verifyReportSignature(tampered, leaf)).toThrow(
      SNPReportSignatureError,
    );
  });

  it("rejects verification with the wrong key", async () => {
    const chainA = await buildChain();
    const chainB = await buildChain();
    const report = buildSnpReport(chainA);
    const blocks = chainB.chainPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
    )!;
    const wrongLeaf = new X509Certificate(blocks[0]!);
    expect(() => verifyReportSignature(report.raw, wrongLeaf)).toThrow(
      SNPReportSignatureError,
    );
  });
});
