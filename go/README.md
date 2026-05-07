# attest (Go)

The Go SDK for **Tresor Attestation**. Verify that an HTTPS endpoint really
is the exact binary you expect, running inside an AMD SEV-SNP confidential VM
— before your application code talks to it.

Also powers the `tresor-verify attest` CLI in [`tresorhq/zero`][zero] for
one-shot command-line checks.

[zero]: https://github.com/tresorhq/zero

## Install

```bash
go get github.com/tresorhq/attest/go/attest
```

## Usage

```go
import "github.com/tresorhq/attest/go/attest"

releaseRoot, err := attest.LoadBundledReleaseRoot() // pinned to this SDK build
if err != nil {
    // handle error
}

tuple, err := attest.Verify(attest.Inputs{
    Envelope:          envelope,            // GET /attestation
    BundleJWS:         bundleJWS,           // GET <trust_bundle_url>
    ReleaseRootPubKey: releaseRoot,         // ed25519.PublicKey
    LiveTLSSPKI:       spki,                // SHA-256 of leaf SPKI from live TLS
    Now:               time.Now(),
})
```

`LoadBundledReleaseRoot` returns the release-root key shipped with the SDK
build (mirrors the Python and TypeScript SDKs). Callers that want to pin
to a different key — e.g. integration tests or air-gapped environments —
can pass any `ed25519.PublicKey` directly.

See [`attest/attest.go`](./attest/attest.go) for the full `Inputs` /
`VerifiedTuple` shapes and the sentinel error list.

## Test

```bash
cd go && go test ./...
```

The `chain_test.go` suite uses real AMD VCEK fixtures from
`google/go-sev-guest/verify/testdata` to validate the chain + report
signature path against actual silicon-signed evidence.
