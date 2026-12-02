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

Requires Node.js >= 20.18.1 for the default entry. ESM-only. The default
entry sends requests with [`undici`](https://github.com/nodejs/undici),
which is what lets it check the TLS key of the connection your request
uses. The browser entry
uses the MIT-licensed `@peculiar/x509` for certificate parsing/verification;
cryptographic operations use WebCrypto.

## Usage

```ts
import { createAttestedFetch } from "@tresorhq/attest";

const attestedFetch = createAttestedFetch();
const resp = await attestedFetch("https://api.tresor.co/v1/models");
```

With the OpenAI SDK:

```ts
import OpenAI from "openai";
import { createAttestedFetch } from "@tresorhq/attest";

const openai = new OpenAI({
  baseURL: "https://api.tresor.co/v1",
  fetch: createAttestedFetch(),
});
```

If verification fails (wrong measurement, expired bundle, MitM proxy,
etc.) the call rejects with an `AttestationError` subclass before any
application data is exchanged.

## How the request is protected

Verification runs **before** your request is sent. Your request then
travels on a connection whose TLS handshake is checked against the
verified key: a server presenting any other key is refused during the
handshake, before a byte of the request is written. If the host's
certificate rotates, the wrapper verifies once more.

Options:

- `releaseRootPubKey` — pin a different release-root key. Accepts a
  `KeyObject`, the raw 32 bytes, or the contents of a key file (hex or
  PEM), e.g. `readFileSync("release-root.pub")`.
- `ca` — extra CA certificate(s) in PEM, for a deployment behind a
  private CA.
- `fetchImpl` — replaces the built-in transport. A custom implementation
  cannot be pinned to the verified key, so this gives up the guarantee
  above; it exists for tests.

Request bodies are buffered in memory before sending, and redirects are
not followed: a 3xx response is returned as it is, because the next hop
would not have been verified. Call
`attestedFetch.close()` to close idle connections when you are done.

## What is verified

Before the first request to a host, the wrapper:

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

## Browser challenged hardware evidence

```ts
import {
  importReleaseRoot,
  verifyHardwareEvidence,
} from "@tresorhq/attest/web";

// Provision this key independently of the evidence and its trust_bundle_url.
const root = await importReleaseRoot(applicationPinnedReleaseRootHex);
const verified = await verifyHardwareEvidence(
  evidenceJson,
  prefetchedBundleJws,
  root,
  expectedReportData, // Uint8Array, exactly 64 bytes
  {
    expectedWorkload: "orchestrator",
    expectedTlsSpkiSha256: independentlyPinnedSpkiHex, // optional
    // Optional Azure policy; exact selected indices, value allowlists:
    // pcrPolicy: { 0: [approvedPcr0Hex], 1: [approvedPcr1Hex] },
    // now: new Date(),
  },
);
```

`verifyHardwareEvidence(evidence: unknown, bundleJws: string,
releaseRoot: CryptoKey, expectedReportData: Uint8Array,
options: VerifyHardwareEvidenceOptions): Promise<VerifiedHardwareEvidence>`
accepts the raw snake-case `HardwareEvidence` wire shape:

- `type: "hardware-seal-key"`, `schema: "tresor.seal-key-evidence/v1"`
- `profile: "snp" | "az-snp-vtpm"`, `workload`, `tls_spki_sha256`,
  `workload_identity_tag`, `workload_identity_manifest_jws`,
  `trust_bundle_url`, `report_data_hex`, `vcek_chain_pem`
- SNP: `snp_report_b64`
- Azure: `hcl_report_b64`, `ak_pub_b64` (DER RSA SubjectPublicKeyInfo),
  `tpm_quote: { message_b64, signature_b64, pcrs_sha256_hex }`

Base64 fields use padded standard base64; digest/tag/PCR hex is exactly
32 bytes, and `report_data_hex` is exactly 64 bytes. PCR values must follow
the signed selection's ascending index order.

The application constructs the expected 64 bytes independently:
`SHA-256(SPKI-digest-bytes || workload-tag-bytes)` in the first 32 bytes;
the canonical challenged run-context digest in the last 32. The SDK checks
the first-half identity binding and **all 64 signed bytes** (SNP
`REPORT_DATA`, or Azure TPM quote `extraData`). It cannot construct or
validate your application-specific canonical context; never derive the
expected challenge from evidence received from the server.

Verification checks:

1. Bundle Ed25519 JWS, freshness, shared schema/policy parser, and expected
   workload (evidence, bundle, and manifest must agree).
2. VCEK chain signatures to exact certificates pinned by the signed bundle,
   validity at `now`, CA/path-length/key-usage constraints, and critical
   extensions (unimplemented critical constraints are rejected).
3. SNP ECDSA-P384/SHA-384 report signature, measurement/tag allowlists, and
   the bundle's boot-loader/SNP/microcode TCB floors.
4. Manifest signature (delegated key if present), tag hash, and workload.
5. Full expected challenge and identity binding. Claimed `report_data_hex`
   is only checked for consistency **after** hardware signature checks.
6. Azure additionally binds the AK to SNP-signed HCL runtime data, checks
   `ak_pub_b64` against that AK, verifies RSA-SSA/SHA-256 over the quote,
   checks the signed PCR selection/digest, and applies `pcrPolicy` if given.
7. Optional independent SPKI pin.

The result contains `profile`, `tlsSpkiSha256`, `measurement`,
`workloadIdentityTag`, `bundleVersion`, `bundleValidUntil: Date`,
`workloadManifest`, `reportData: Uint8Array` (authenticated 64-byte
challenge), and, for Azure, `pcrsSha256: Record<number, string>` keyed by
authenticated PCR index. Digest/tag outputs are lowercase hex. Failures
reject with the exported `AttestationError` subclasses; PCR policy
rejection uses `TPMQuotePCRPolicyMismatchError`. There is no bypass option,
Node verifier callback, proxy, or network I/O. Inputs are snapshotted before
asynchronous verification.

### Limits and application responsibilities

- Needs a secure-context WebCrypto implementation supporting Ed25519,
  ECDSA P-384/SHA-384, RSA-PSS (AMD certificate chains), and
  RSASSA-PKCS1-v1_5/SHA-256 (Azure quotes). Unsupported crypto fails;
  there is no success-shaped fallback.
- Browsers cannot inspect live HTTPS TLS SPKI. The returned digest is
  hardware-bound evidence, **not** proof of the browser's TLS peer key.
  `expectedTlsSpkiSha256` only compares an independently supplied pin.
- This API does not read the trust bundle's `allowed_vtpm_pcrs` (the Node
  verifier enforces it), and the bundle schema has no SNP guest-policy
  constraints. Without caller `pcrPolicy`, Azure establishes
  PCR integrity, not approval of those PCR values. Only one SHA-256 PCR bank,
  a 24-bit selection, and RSA-SSA quotes are supported; other forms fail closed.
- As in the existing Node verifier, the TCB floor checks reported
  boot-loader/SNP/microcode bytes, not the TEE byte. This API does not add
  AMD-specific VCEK extension checks (chip ID or certificate TCB/report
  correspondence), SNP guest-policy/debug/migration checks, or revocation
  fetching. Do not interpret success as those additional policy guarantees.
- It verifies challenged evidence, not the application's run-seal signature,
  canonical context, nonce lifecycle, or key-possession proof. Verify those
  separately before trusting the run. Fresh Azure quotes do not by themselves
  establish freshness of the underlying HCL report.
- `trust_bundle_url` is informational. The caller fetches the bundle and
  independently provisions the release root; the verifier never learns roots
  from evidence. Callers own time trust and any maximum bundle lifetime.

The existing Node `verify` / `verifyAzVTPM` APIs and their 32-byte TLS-binding
behavior are unchanged. Legacy Azure quotes with 32-byte `extraData` are
deliberately rejected by this challenged 64-byte API.

This is an additive API, not a change to the trust protocol: existing
Node/browser exports, legacy envelope and trust-bundle shapes, synchronous
Node signatures/defaults, return shapes, and existing error classes remain
unchanged. Node `verifyAzVTPM` and `verifyEnvelopeJson` still reject 64-byte
quote `extraData` for the legacy Azure schema. Node SNP verification still
checks only the first 32 report-data bytes for its legacy TLS binding.
Applications must explicitly call `verifyHardwareEvidence` with the separate
seal-key evidence schema to opt into full challenged 64-byte verification.

## Development

```bash
npm install
npm test
npm run build
```

## License

[Apache-2.0](LICENSE).
