/**
 * Release-root pubkey loader. Mirrors `_release_root.py`.
 *
 * The bundled file lives at `data/release-root.pub` (sibling of `dist/`)
 * and contains a 32-byte raw Ed25519 public key encoded as hex, optionally
 * preceded by `#` comment lines.
 */

import { createPublicKey, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { BundleMalformedError } from "./errors.js";

const RAW_KEY_LEN = 32;

/** Parse a hex-encoded raw Ed25519 public key (with `#` comments allowed). */
export function parseReleaseRoot(text: string): KeyObject {
  const cleaned = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"))
    .join("");
  if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
    throw new BundleMalformedError("release-root pubkey is not valid hex");
  }
  const raw = Buffer.from(cleaned, "hex");
  if (raw.length !== RAW_KEY_LEN) {
    throw new BundleMalformedError(
      `release-root pubkey must be ${RAW_KEY_LEN} bytes, got ${raw.length}`,
    );
  }
  // Wrap in SPKI DER so node:crypto can ingest it.
  // Ed25519 SPKI prefix: SEQUENCE { SEQUENCE { OID 1.3.101.112 } BIT STRING { 0x00 || rawKey } }
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  const spki = Buffer.concat([spkiPrefix, raw]);
  return createPublicKey({ key: spki, format: "der", type: "spki" });
}

/** Load the bundled placeholder release-root key. */
export function loadBundledReleaseRoot(): KeyObject {
  const here = dirname(fileURLToPath(import.meta.url));
  // dist/ ships alongside data/. In source mode (vitest) we are in src/.
  const candidates = [
    join(here, "..", "data", "release-root.pub"),
    join(here, "..", "..", "data", "release-root.pub"),
  ];
  for (const path of candidates) {
    try {
      const text = readFileSync(path, "utf8");
      return parseReleaseRoot(text);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
    }
  }
  throw new Error(
    `could not find bundled release-root.pub; tried: ${candidates.join(", ")}`,
  );
}
