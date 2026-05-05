// Minimal smoke test for @tresorhq/attest.
//
// Verifies the AMD SEV-SNP attestation of the target host on the first
// request, then performs a plain `fetch` against `/v1/models`.
//
// Usage:
//   node index.mjs
//   ATTEST_HOST=https://your-private-deployment.example.com node index.mjs
//   ATTEST_PATH=/v1/models node index.mjs

import { readFileSync } from "node:fs";

import {
  createAttestedFetch,
  AttestationError,
  parseReleaseRoot,
} from "@tresorhq/attest";

const host = process.env.ATTEST_HOST ?? "https://api.tresor.co";
const path = process.env.ATTEST_PATH ?? "/v1/models";
const url = new URL(path, host).toString();

// Optional override for self-hosted deployments / local mock workloads.
const releaseRootPath = process.env.TRESOR_RELEASE_ROOT_PATH;
const releaseRootPubKey = releaseRootPath
  ? parseReleaseRoot(readFileSync(releaseRootPath, "utf8"))
  : undefined;

// Transitional probe: skip cleanly when the host is not serving an
// attestation envelope right now (e.g. fleet down, ingress 502).
const probeUrl = new URL("/attestation", host).toString();
try {
  const probe = await fetch(probeUrl);
  if (!probe.ok) {
    console.log(
      `skip: ${probeUrl} returned HTTP ${probe.status}; ` +
        "the live fleet is not serving an attestation envelope right now.",
    );
    process.exit(0);
  }
} catch (err) {
  console.log(`skip: probe of ${probeUrl} failed: ${err?.message ?? err}`);
  process.exit(0);
}

const attestedFetch = createAttestedFetch({ releaseRootPubKey });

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
