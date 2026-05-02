# Examples

Runnable consumer apps for the Tresor [attested-API-pinning][spec] SDKs. Each
example installs the SDK from a relative path so it doubles as a smoke test
during development and as copy-pasteable docs for users.

[spec]: https://github.com/tresorhq/platform/blob/main/docs/specs/proposed/attested-api-pinning.md

| Example                          | SDK                | What it does                                             |
| -------------------------------- | ------------------ | -------------------------------------------------------- |
| [`node-fetch`](./node-fetch)     | `@tresorhq/attest` | Plain `createAttestedFetch` against a Tresor fleet host  |
| [`node-openai`](./node-openai)   | `@tresorhq/attest` | OpenAI SDK wired with `createAttestedFetch`              |
| [`python-httpx`](./python-httpx) | `tresorhq-attest`  | `httpx.Client(transport=AttestedTransport())` smoke test |

The default target host is `https://api-test.fleet.trytresor.com` (the Tresor
test fleet). Override via `ATTEST_HOST` to point at production or a private
deployment.

## Pre-flight

Build / install the SDK once before running any example:

```bash
# TypeScript
(cd ../typescript && pnpm install && pnpm build)

# Python
(cd ../python && python -m pip install -e .)
```

Then follow the per-example README.

## How CI uses them

The unauthenticated examples (`node-fetch`, `python-httpx`) run in
[`.github/workflows/examples-live.yml`](../.github/workflows/examples-live.yml)
on every push to `main`, on PRs that touch `typescript/`, `python/`, or
`examples/`, and on a daily cron. They hit `https://api-test.fleet.trytresor.com`
and exercise the full attestation path against the live test fleet — catching
both SDK regressions and drift in the deployed enclave image.

The OpenAI example (`node-openai`) requires an API key and is **not** run
automatically; use it for manual smoke tests before publishing or to reproduce
customer-reported issues.

The default `pnpm test` / `pytest` runs remain hermetic — they don't touch the
network and don't depend on the fleet being up.
