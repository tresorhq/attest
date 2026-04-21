# tresor-attest (Go)

Reference verifier library implementing §9.2 of the
[attested API pinning spec][spec]. Consumed by the `tresor-verify attest`
CLI in [`tresorhq/zero`][zero] and (eventually) by Go callers that want to
pin an HTTPS endpoint to specific SEV-SNP measurements.

[spec]: https://github.com/tresorhq/platform/blob/main/docs/specs/proposed/attested-api-pinning.md
[zero]: https://github.com/tresorhq/zero

## Install

```bash
go get github.com/tresorhq/tresor-attest/go/attest
```

## Usage

```go
import "github.com/tresorhq/tresor-attest/go/attest"

tuple, err := attest.Verify(attest.Inputs{
    Envelope:          envelope,            // GET /attestation
    BundleJWS:         bundleJWS,           // GET <trust_bundle_url>
    ReleaseRootPubKey: releaseRoot,         // ed25519.PublicKey
    LiveTLSSPKI:       spki,                // SHA-256 of leaf SPKI from live TLS
    Now:               time.Now(),
})
```

See [`attest/attest.go`](./attest/attest.go) for the full `Inputs` /
`VerifiedTuple` shapes and the sentinel error list.

## Test

```bash
cd go && go test ./...
```

The `chain_test.go` suite uses real AMD VCEK fixtures from
`google/go-sev-guest/verify/testdata` to validate the chain + report
signature path against actual silicon-signed evidence.
