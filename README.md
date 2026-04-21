# tresor-attest

Verifier libraries and CLI for the Tresor [attested API pinning][spec]
protocol — proves your HTTPS endpoint is a specific binary running in an
AMD SEV-SNP confidential VM.

[spec]: https://github.com/tresorhq/platform/blob/main/docs/specs/proposed/attested-api-pinning.md

## Packages

| Path            | Status | Purpose                                                            |
| --------------- | ------ | ------------------------------------------------------------------ |
| [`go/`]         | alpha  | Reference verifier library (used by `tresor-verify` CLI).          |
| [`python/`]     | alpha  | `httpx` transport (`AttestedTransport`); PyPI `tresor-attest`.     |
| [`typescript/`] | alpha  | `fetch` wrapper; npm `@tresorhq/attest` (Node ≥ 20, ESM, no deps). |

[`go/`]: ./go
[`python/`]: ./python
[`typescript/`]: ./typescript

## License

[Apache-2.0](LICENSE).
