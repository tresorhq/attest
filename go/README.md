# attest (Go)

The Go SDK for **Tresor Attestation**. Verify that an HTTPS endpoint really
is the exact binary you expect, running inside an AMD SEV-SNP confidential VM
— before your application code talks to it.

The module also contains the [`tresor-verify`](#tresor-verify-cli) CLI for
one-shot command-line checks, and the [`receipts`](./receipts) package for
verifying signed receipts.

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

## `tresor-verify` CLI

```bash
go install github.com/tresorhq/attest/go/cmd/tresor-verify@latest
```

```bash
# Is this endpoint an attested workload? Uses the built-in release-root key
# unless --release-root names a key file (hex, PEM or raw).
tresor-verify attest --url https://api.example.com

# Verify a saved receipt end to end. The signing key comes from the trust
# bundle the receipt embeds, which is checked against the release root.
tresor-verify receipt receipt.json

# Also check the signature against the endpoint's live key set, and fail if
# the receipt lacks the material for any check.
tresor-verify receipt --strict \
  --jwks-url https://api.example.com/.well-known/jwks.json receipt.json

# Check the router's sample receipt: which key, build and measurement sign
# receipts at this endpoint. Needs no API key.
tresor-verify receipt --strict https://api.example.com/verify/receipt

# List an endpoint's receipt signing keys.
tresor-verify jwks https://api.example.com/.well-known/jwks.json
```

Each command exits non-zero on failure and takes `--json` (except `jwks`)
for machine-readable output; `tresor-verify <command> --help` lists the flags.

## Test

```bash
cd go && go test ./...
```

The `chain_test.go` suite uses real AMD VCEK fixtures from
`google/go-sev-guest/verify/testdata` to validate the chain + report
signature path against actual silicon-signed evidence.
