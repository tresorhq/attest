/**
 * Release-root pubkey loader (browser variant). Takes the same hex text
 * format as the Node loader (`# comment` lines + 64 hex chars) and
 * imports it as a WebCrypto Ed25519 verify key.
 */

import { hexToBytes } from "./b64url.js";

const RAW_KEY_LEN = 32;

/**
 * Parse a release-root pubkey from text (raw 32-byte Ed25519 key, hex
 * encoded, optionally preceded by `#` comment lines) and import it as a
 * WebCrypto verify key.
 *
 * Throws if WebCrypto Ed25519 is unavailable in this environment.
 */
export async function importReleaseRoot(text: string): Promise<CryptoKey> {
  const cleaned = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"))
    .join("");
  const raw = hexToBytes(cleaned);
  if (raw.length !== RAW_KEY_LEN) {
    throw new Error(
      `release-root pubkey must be ${RAW_KEY_LEN} bytes, got ${raw.length}`,
    );
  }
  return crypto.subtle.importKey(
    "raw",
    raw as BufferSource,
    { name: "Ed25519" },
    false,
    ["verify"],
  );
}
