# attest

Verifier libraries and CLI for the Tresor [attested API pinning][spec]
protocol — proves your HTTPS endpoint is a specific binary running in an
AMD SEV-SNP confidential VM.

[spec]: https://github.com/tresorhq/platform/blob/main/docs/specs/proposed/attested-api-pinning.md

## Packages

| Path            | Distribution                              | Status |
| --------------- | ----------------------------------------- | ------ |
| [`go/`]         | `github.com/tresorhq/attest/go`           | alpha  |
| [`python/`]     | PyPI `tresorhq-attest` (import `attest`)  | alpha  |
| [`typescript/`] | npm `@tresorhq/attest` (Node ≥ 20, ESM)   | alpha  |

[`go/`]: ./go
[`python/`]: ./python
[`typescript/`]: ./typescript

## License

[Apache-2.0](LICENSE).
