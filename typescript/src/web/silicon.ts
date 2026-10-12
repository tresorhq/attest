import {
  BasicConstraintsExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  X509Certificate,
} from "@peculiar/x509";

import {
  AMDRootMissingError,
  SNPParseError,
  SNPReportSignatureError,
  VCEKChainInvalidError,
} from "../errors.js";
import { bytesToHex } from "./b64url.js";

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)),
  );
}

function certificates(pem: string): X509Certificate[] {
  const blocks =
    pem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g,
    ) ?? [];
  if (!blocks.length)
    throw new VCEKChainInvalidError("PEM contains no certificates");
  return blocks.map((block) => new X509Certificate(block));
}

function isCa(cert: X509Certificate): boolean {
  return cert.getExtension(BasicConstraintsExtension)?.ca === true;
}

function checkCertificate(
  cert: X509Certificate,
  now: Date,
  caBelow: number,
): void {
  if (now < cert.notBefore || now > cert.notAfter) {
    throw new VCEKChainInvalidError("certificate outside its validity period");
  }
  const basic = cert.getExtension(BasicConstraintsExtension);
  if (basic?.pathLength !== undefined && caBelow > basic.pathLength) {
    throw new VCEKChainInvalidError(
      "certificate path-length constraint exceeded",
    );
  }
  const usage = cert.getExtension(KeyUsagesExtension);
  const required = isCa(cert)
    ? KeyUsageFlags.keyCertSign
    : KeyUsageFlags.digitalSignature;
  if (usage && !(usage.usages & required)) {
    throw new VCEKChainInvalidError(
      "certificate key usage does not permit this signature",
    );
  }
  const seen = new Set<string>();
  for (const extension of cert.extensions) {
    if (seen.has(extension.type)) {
      throw new VCEKChainInvalidError("duplicate certificate extension");
    }
    seen.add(extension.type);
    // Only these critical constraints are implemented here; fail closed on others.
    if (
      extension.critical &&
      !["2.5.29.19", "2.5.29.15"].includes(extension.type)
    ) {
      throw new VCEKChainInvalidError(
        `unsupported critical extension ${extension.type}`,
      );
    }
  }
}

async function leafKey(
  chainPem: string,
  rootPem: string,
  now: Date,
): Promise<CryptoKey> {
  if (!rootPem.trim())
    throw new AMDRootMissingError("trust bundle has empty amd_root_ca_pem");
  try {
    const chain = certificates(chainPem);
    const roots = certificates(rootPem);
    const leaves = chain.filter((cert) => !isCa(cert));
    if (leaves.length !== 1) {
      throw new VCEKChainInvalidError(
        "expected exactly one VCEK leaf certificate",
      );
    }
    const leaf = leaves[0]!;
    const candidates = [...roots, ...chain];
    async function path(
      current: X509Certificate,
      seen: Set<string>,
      caBelow: number,
    ): Promise<boolean> {
      const id = bytesToHex(new Uint8Array(current.rawData));
      if (seen.has(id) || seen.size >= 8) return false;
      checkCertificate(current, now, caBelow);
      // Pin the entire certificate, never merely its attacker-controlled subject name.
      if (
        roots.some((root) =>
          equalBytes(
            new Uint8Array(root.rawData),
            new Uint8Array(current.rawData),
          ),
        )
      )
        return isCa(current);
      const nextSeen = new Set(seen).add(id);
      for (const issuer of candidates) {
        if (issuer.subject !== current.issuer || !isCa(issuer)) continue;
        if (
          !(await current.verify(
            { publicKey: issuer.publicKey, signatureOnly: true },
            crypto,
          ))
        )
          continue;
        if (await path(issuer, nextSeen, caBelow + (isCa(current) ? 1 : 0)))
          return true;
      }
      return false;
    }
    if (!(await path(leaf, new Set(), 0))) {
      throw new VCEKChainInvalidError(
        "VCEK chain does not reach a pinned AMD root",
      );
    }
    return await leaf.publicKey.export(
      { name: "ECDSA", namedCurve: "P-384" },
      ["verify"],
      crypto,
    );
  } catch (error) {
    if (error instanceof VCEKChainInvalidError) throw error;
    throw new VCEKChainInvalidError(
      `VCEK chain verification failed: ${(error as Error).message}`,
    );
  }
}

/** Authenticate the report before returning any of its claims. */
export async function verifySilicon(
  report: Uint8Array,
  chainPem: string,
  rootPem: string,
  now: Date,
): Promise<{
  reportData: Uint8Array;
  measurement: string;
  tcb: { bootLoader: number; tee: number; snp: number; microcode: number };
}> {
  if (report.length !== 1184)
    throw new SNPParseError("SNP report must be exactly 1184 bytes");
  const key = await leafKey(chainPem, rootPem, now);
  // SNP stores each P-384 scalar in a 72-byte little-endian slot; WebCrypto uses P1363.
  const signature = new Uint8Array(96);
  for (let scalar = 0; scalar < 2; scalar++) {
    const offset = 0x2a0 + scalar * 72;
    if (report.subarray(offset + 48, offset + 72).some((byte) => byte !== 0)) {
      throw new SNPReportSignatureError("nonzero P-384 scalar padding");
    }
    signature.set(report.slice(offset, offset + 48).reverse(), scalar * 48);
  }
  let valid: boolean;
  try {
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-384" },
      key,
      signature,
      report.slice(0, 0x2a0),
    );
  } catch (error) {
    throw new SNPReportSignatureError(
      `SNP signature verification failed: ${(error as Error).message}`,
    );
  }
  if (!valid)
    throw new SNPReportSignatureError("SNP report signature did not verify");
  return {
    reportData: report.slice(0x50, 0x90),
    measurement: bytesToHex(report.slice(0x90, 0xc0)),
    tcb: {
      bootLoader: report[0x180]!,
      tee: report[0x181]!,
      snp: report[0x186]!,
      microcode: report[0x187]!,
    },
  };
}
