# node-openai example

Use the [official OpenAI SDK](https://www.npmjs.com/package/openai) against a
Tresor enclave with every request verified by `@tresorhq/attest`.

## Run

```bash
# Build the SDK first (only needed once / after SDK changes):
(cd ../../typescript && pnpm install && pnpm build)

pnpm install

export TRESOR_API_KEY=tr_live_...   # issued via console.tresor.co
pnpm start
```

Override the host or model:

```bash
ATTEST_HOST=https://your-private-deployment.example.com \
ATTEST_MODEL=gpt-oss-120b \
TRESOR_API_KEY=tr_live_... \
pnpm start
```

## What's pinned

Every HTTP call the OpenAI client makes (chat completions, models list,
embeddings, …) flows through `createAttestedFetch`. On the first request to a
host the SDK verifies:

- the AMD SEV-SNP report and VCEK chain
- the workload measurement against the trust bundle's allowlist
- the TLS SubjectPublicKeyInfo against `REPORT_DATA[0:32]`
- the trust bundle's JWS against the bundled release-root key

If any check fails the OpenAI SDK surfaces an `APIConnectionError` whose
`.cause` is the typed `AttestationError`. No prompt or completion data is
exchanged in that case.
