// Minimal smoke test for @tresorhq/attest.
//
// Verifies the AMD SEV-SNP attestation of the target host on the first
// request, then performs a plain `fetch` against `/v1/models`.
//
// Usage:
//   node index.mjs
//   ATTEST_HOST=https://api.trytresor.com node index.mjs
//   ATTEST_PATH=/v1/models node index.mjs

import { createAttestedFetch, AttestationError } from "@tresorhq/attest";

const host = process.env.ATTEST_HOST ?? "https://api-test.fleet.trytresor.com";
const path = process.env.ATTEST_PATH ?? "/v1/models";
const url = new URL(path, host).toString();

const attestedFetch = createAttestedFetch();

try {
  console.log(`→ ${url}`);
  const resp = await attestedFetch(url);
  const body = await resp.text();
  console.log(`← ${resp.status} ${resp.statusText}`);
  console.log(body.slice(0, 400));
  console.log(
    `\nverification cache size: ${attestedFetch.cache.size()} entry(ies)`,
  );
} catch (err) {
  if (err instanceof AttestationError) {
    console.error(
      `attestation failed: ${err.constructor.name}: ${err.message}`,
    );
    process.exitCode = 2;
  } else {
    console.error(err);
    process.exitCode = 1;
  }
}
