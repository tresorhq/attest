/**
 * Release-root pubkey loader. Mirrors `_release_root.py`.
 *
 * The bundled file lives at `data/release-root.pub` (sibling of `dist/`)
 * and contains a 32-byte raw Ed25519 public key encoded as hex, optionally
 * preceded by `#` comment lines.
 */

import { createPublicKey, KeyObject } from "node:crypto";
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

/**
 * What callers may pass as a release-root key: a key object, the raw 32
 * bytes, or the contents of a key file (hex or PEM).
 */
export type ReleaseRootInput = KeyObject | Uint8Array | string;

/** Return `value` as a key object; `undefined` means the bundled key. */
export function loadReleaseRoot(value?: ReleaseRootInput): KeyObject {
  if (value === undefined) return loadBundledReleaseRoot();
  if (value instanceof KeyObject) return value;
  if (typeof value !== "string" && value.length === RAW_KEY_LEN) {
    return parseReleaseRoot(Buffer.from(value).toString("hex"));
  }
  const text =
    typeof value === "string" ? value : Buffer.from(value).toString("utf8");
  if (!text.includes("-----BEGIN")) return parseReleaseRoot(text);
  let key: KeyObject;
  try {
    key = createPublicKey(text);
  } catch (e) {
    throw new BundleMalformedError(
      `release-root PEM: ${(e as Error).message}`,
    );
  }
  if (key.asymmetricKeyType !== "ed25519") {
    throw new BundleMalformedError(
      "release-root PEM is not an Ed25519 public key",
    );
  }
  return key;
}

/** Load the bundled release-root key. */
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
