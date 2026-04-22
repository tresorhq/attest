# AGENTS.md

> Briefing for AI coding agents working in **attest** (`github.com/tresorhq/attest`).

## Repository purpose

Polyglot home for client-side verifiers of the Tresor
[attested-API-pinning protocol][spec]. Customers depend on these
libraries to pin their HTTPS traffic to specific SEV-SNP-attested
binaries.

[spec]: https://github.com/tresorhq/platform/blob/main/docs/specs/proposed/attested-api-pinning.md

## Layout

```
attest/
  go/            # Reference Go verifier (consumed by tresor-verify CLI).
    attest/      # Library package: Verify(), Envelope, TrustBundle, errors.
    go.mod       # module github.com/tresorhq/attest/go
  python/        # httpx AttestedTransport, PyPI `tresorhq-attest` (import `attest`).
  typescript/    # fetch wrapper, npm `@tresorhq/attest` (Node ≥ 20, ESM).
```

## Boundaries

- **No product specifics.** This repo names neither customers, fleets, nor
  internal services. Anyone running the spec on their own infrastructure
  can use it.
- **No I/O in the library core.** `attest.Verify` takes pre-fetched bytes
  and returns a verified tuple or a typed error. Network/HTTP belongs in
  the CLI (in `tresorhq/zero`) and the SDK transport layer.
- **All language ports must implement the same spec §9.2 steps in the
  same order**, and surface the same conceptual error set (sentinel /
  exception class names may differ idiomatically per language).

## Build & test

### Go

```bash
cd go && go vet ./... && go test -count=1 ./...
```

The chain-verification tests pull real AMD VCEK fixtures from
`google/go-sev-guest/verify/testdata`; no live TEE required.

### Local cross-repo dev

When working on `attest` together with `tresor-zero` (which hosts
the `tresor-verify` CLI consuming this library), use a Go workspace or a
`replace` directive in `tresor-zero/go.mod`:

```
replace github.com/tresorhq/attest/go => ../attest/go
```

Remove the directive before tagging a release.

## License

Apache-2.0.
