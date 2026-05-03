# attest

**Tresor Attestation SDKs** — drop-in `fetch` / `httpx` wrappers (and a Go
library) that verify, on every request, that the HTTPS endpoint you're calling
really is the exact binary you expect, running inside an AMD SEV-SNP
confidential VM. If verification fails, your client refuses to send the
request — no prompt, no payload, nothing leaks to a tampered host.

Use it whenever you want hard cryptographic proof that the server on the other
end of your TLS connection hasn't been swapped, patched, or proxied.

## Packages

| Path            | Distribution                             | Status |
| --------------- | ---------------------------------------- | ------ |
| [`go/`]         | `github.com/tresorhq/attest/go`          | alpha  |
| [`python/`]     | PyPI `tresorhq-attest` (import `attest`) | alpha  |
| [`typescript/`] | npm `@tresorhq/attest` (Node ≥ 20, ESM)  | alpha  |

[`go/`]: ./go
[`python/`]: ./python
[`typescript/`]: ./typescript

## License

[Apache-2.0](LICENSE).
