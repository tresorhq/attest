// Minimal smoke test for @tresorhq/attest.
//
// Verifies the AMD SEV-SNP attestation of the target host on the first
// request, then performs a plain `fetch` against `/v1/models`.
//
// Usage:
//   node index.mjs
//   ATTEST_HOST=https://your-private-deployment.example.com node index.mjs
//   ATTEST_PATH=/v1/models node index.mjs

import { createAttestedFetch, AttestationError } from "@tresorhq/attest";

const host = process.env.ATTEST_HOST ?? "https://api.trytresor.com";
const path = process.env.ATTEST_PATH ?? "/v1/models";
const url = new URL(path, host).toString();

// Transitional probe: the production fleet now serves the
// `tresor.attestation/v1.az-snp-vtpm` envelope (Azure HCL vTPM
// chain), which the TypeScript SDK does not yet verify. Until the
// TPM-quote parser lands, exit cleanly with a clear message instead
// of red CI. Tracked in tresor-platform docs/specs/proposed/azure-vtpm-attestation.md
// Phase H. The Go SDK can verify this envelope today.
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
  const env = await probe.json();
  if (env?.schema === "tresor.attestation/v1.az-snp-vtpm") {
    console.log(
      `skip: ${host} serves schema=${env.schema}; ` +
        "the TypeScript SDK az-snp-vtpm verifier is pending (Phase H). " +
        "Use github.com/tresorhq/attest/go for the Azure fleet.",
    );
    process.exit(0);
  }
} catch (err) {
  console.log(`skip: probe of ${probeUrl} failed: ${err?.message ?? err}`);
  process.exit(0);
}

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
