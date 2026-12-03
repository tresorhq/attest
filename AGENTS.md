# AGENTS.md

> Briefing for AI coding agents working in **attest** (`github.com/tresorhq/attest`).

## Repository purpose

Polyglot home for client-side verifiers of the Tresor
[attested-API-pinning protocol][spec], plus the `tresor-verify` CLI and
Go receipt verifier. Customers depend on these libraries to pin their
HTTPS traffic to specific SEV-SNP-attested binaries and verify signed
receipts.

[spec]: https://docs.tresor.co/concepts/attestation

## Layout

```
attest/
  go/
    attest/            # Reference Go verifier: Verify(), Envelope, TrustBundle, errors.
    receipts/          # Go receipt verifier (ES256 + embedded trust-bundle chain).
    cmd/tresor-verify/ # One-shot CLI (`tresor-verify attest`, `receipt`, `jwks`).
    go.mod             # module github.com/tresorhq/attest/go
  python/              # httpx AttestedTransport, PyPI `tresorhq-attest` (import `attest`).
  typescript/          # fetch wrapper, npm `@tresorhq/attest` (Node ≥ 20, ESM + browser `./web`).
  conformance/         # Cross-language test fixtures and mock workload generator.
```

## Boundaries

- **No product specifics.** This repo names neither customers, fleets, nor
  internal services. Anyone running the spec on their own infrastructure
  can use it.
- **No I/O in the library core.** `attest.Verify` takes pre-fetched bytes
  and returns a verified tuple or a typed error. Network/HTTP belongs in
  the CLI (`go/cmd/tresor-verify`) and the SDK transport layer.
- **All language ports must implement the same verifier steps in the
  same order**, and surface the same conceptual error set (sentinel /
  exception class names may differ idiomatically per language).

## Build & test

### Go

```bash
cd go && go vet ./... && go test -count=1 ./...
```

The chain-verification tests pull real AMD VCEK fixtures from
`google/go-sev-guest/verify/testdata`; no live TEE required.

## License

Apache-2.0.
