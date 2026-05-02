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

## Not part of CI by default

These examples hit a live attested endpoint. They are **not** wired into the
default `pnpm test` / `pytest` runs. Use them for:

- manual SDK smoke tests before publishing
- reproducing customer-reported issues
- demoing the SDK end-to-end
