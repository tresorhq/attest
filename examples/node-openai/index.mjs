// Drive the OpenAI SDK through createAttestedFetch.
//
// Every HTTP request the OpenAI client makes is verified against the
// pinned release root; if the enclave's measurement, TLS SPKI, or
// trust bundle is wrong the call rejects with an AttestationError
// before any prompt or completion is exchanged.
//
// Usage:
//   TRESOR_API_KEY=tr_live_... node index.mjs
//   TRESOR_API_KEY=tr_live_... ATTEST_HOST=https://your-private-deployment.example.com node index.mjs

import { readFileSync } from "node:fs";

import OpenAI from "openai";
import {
  createAttestedFetch,
  AttestationError,
  parseReleaseRoot,
} from "@tresorhq/attest";

const apiKey = process.env.TRESOR_API_KEY;
if (!apiKey) {
  console.error("set TRESOR_API_KEY=tr_live_... before running");
  process.exit(1);
}

const baseURL = new URL(
  "/v1",
  process.env.ATTEST_HOST ?? "https://api.tresor.co",
).toString();

const model = process.env.ATTEST_MODEL ?? "gpt-oss-120b";

// Optional override for self-hosted deployments / local mock workloads.
const releaseRootPath = process.env.TRESOR_RELEASE_ROOT_PATH;
const releaseRootPubKey = releaseRootPath
  ? parseReleaseRoot(readFileSync(releaseRootPath, "utf8"))
  : undefined;

const openai = new OpenAI({
  apiKey,
  baseURL,
  fetch: createAttestedFetch({ releaseRootPubKey }),
});

try {
  const resp = await openai.chat.completions.create({
    model,
    messages: [{ role: "user", content: "Say hello in one short sentence." }],
  });
  console.log(resp.choices[0]?.message?.content ?? "(no content)");
} catch (err) {
  // OpenAI SDK wraps fetch errors in APIConnectionError; the original
  // AttestationError is on `err.cause`.
  const cause = err?.cause ?? err;
  if (cause instanceof AttestationError) {
    console.error(
      `attestation failed: ${cause.constructor.name}: ${cause.message}`,
    );
    process.exitCode = 2;
  } else {
    console.error(err);
    process.exitCode = 1;
  }
}
