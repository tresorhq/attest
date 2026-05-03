# @tresorhq/attest (TypeScript)

[![npm](https://img.shields.io/npm/v/@tresorhq/attest.svg)](https://www.npmjs.com/package/@tresorhq/attest)
[![Node](https://img.shields.io/node/v/@tresorhq/attest.svg)](https://www.npmjs.com/package/@tresorhq/attest)
[![License](https://img.shields.io/npm/l/@tresorhq/attest.svg)](https://github.com/tresorhq/attest/blob/main/LICENSE)

The TypeScript / Node.js SDK for **Tresor Attestation**. A drop-in `fetch`
wrapper that verifies, on every request, that the HTTPS endpoint you're
calling really is the exact binary running inside an AMD SEV-SNP confidential
VM — before any request data leaves your process.

Works out of the box with `fetch`, the OpenAI Node SDK, and anything else
that accepts a custom `fetch` implementation.

## Install

```bash
npm install @tresorhq/attest
# or: pnpm add @tresorhq/attest
```

Requires Node.js ≥ 20. ESM-only. Zero runtime dependencies.

## Usage

```ts
import { createAttestedFetch } from "@tresorhq/attest";

const attestedFetch = createAttestedFetch();
const resp = await attestedFetch("https://api.trytresor.com/v1/models");
```

With the OpenAI SDK:

```ts
import OpenAI from "openai";
import { createAttestedFetch } from "@tresorhq/attest";

const openai = new OpenAI({
  baseURL: "https://api.trytresor.com/v1",
  fetch: createAttestedFetch(),
});
```

If verification fails (wrong measurement, expired bundle, MitM proxy,
etc.) the call rejects with an `AttestationError` subclass before any
application data is exchanged.

## What is verified

On the first request per `(host, TLS cert)`, the wrapper:

1. fetches `GET /attestation` from the host
2. fetches the JWS at `trust_bundle_url`
3. verifies the JWS against the pinned release root key (bundled with
   the package; override via
   `createAttestedFetch({ releaseRootPubKey: ... })`)
4. verifies the VCEK certificate chain up to the AMD root in the bundle
5. verifies the SNP report's ECDSA-P384 signature against the VCEK leaf
6. checks `MEASUREMENT`, `workload_identity_tag`, and `REPORTED_TCB`
   against the bundle's allowlists/floor
7. checks `REPORT_DATA[0:32] == SHA-256(tls_spki || workload_identity_tag)`
8. checks the live TLS SubjectPublicKeyInfo SHA-256 matches the envelope

The verified tuple is cached until the TLS cert rotates or the bundle
expires.

## Lower-level API

```ts
import {
  parseEnvelope,
  verify,
  loadBundledReleaseRoot,
} from "@tresorhq/attest";

const envelope = parseEnvelope(JSON.parse(httpResponseBody));
const verified = verify(
  envelope,
  bundleJws,
  loadBundledReleaseRoot(),
  liveTlsSpkiSha256,
);
```

## Development

```bash
npm install
npm test
npm run build
```

## License

[Apache-2.0](LICENSE).
