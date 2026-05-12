# Cross-SDK conformance fixtures

This directory holds **byte-identical** attestation fixtures that every
SDK port (Go, Python, TypeScript) verifies in its test suite. Its purpose
is to lock the three implementations together: if any SDK silently
diverges from the spec § 9.2 algorithm, its conformance test fails.

## Layout

```
conformance/
  README.md                     # this file
  fixtures/
    v1/                         # tresor.attestation/v1 (bare-metal SNP)
      envelope.json             # the GET /attestation response
      bundle.jws                # the trust-bundle JWS (compact form)
      release-root.pub.pem      # release root Ed25519 pubkey
      live_tls_spki.bin         # raw bytes the verifier should pass as live SPKI
      expected.json             # the VerifiedTuple every SDK must return
    v1.delegated/               # same shape; bundle delegates manifest signing
      ...                       # bundle has delegated_keys.workload_manifest;
      workload-manifest.pub.pem # the delegated key (informational)
    v1.az-snp-vtpm/             # captured Azure HCL vTPM envelope (Phase 4)
      ...                       # may be absent in dev branches; tests skip
  cmd/
    gen-v1/                     # Go fixture generator for the v1 profile
    mock-workload/              # Local TLS mock workload (used by examples-live CI)
```

## Regenerating

```bash
cd conformance/cmd/gen-v1
go run . ../../fixtures/v1
go run . -delegated ../../fixtures/v1.delegated
```

The `-delegated` flag emits a fixture whose trust bundle includes
`delegated_keys.workload_manifest` (spec §10) and whose in-image
manifest JWS is signed by that delegated key — exercising the two-tier
verification path. SDKs that don't honour the delegation field will
fail the manifest-signature step on this fixture.

Fixtures are deterministic in shape but use freshly-generated keys; the
SHA-256 of the files will change every regeneration. The Go test suite,
the Python `tests/test_conformance.py`, and the TypeScript
`tests/conformance.test.ts` all load whatever bytes are committed.

## How it relates to per-SDK fixtures

Each SDK still has its own synthetic fixture builder in its own test
suite (Python `tests/conftest.py`, TypeScript `tests/fixtures.ts`,
Go `attest_test.go`). Those exist for negative-path coverage (mutate one
field, expect this error class). The conformance fixture is the
positive-path **agreement test** — three implementations consuming the
same bytes must return the same result.

## SPKI binding

Real fleet evidence binds the SNP `REPORT_DATA` to the live TLS server's
`SubjectPublicKeyInfo` hash. The conformance fixture uses a
deterministic 32-byte placeholder `live_tls_spki.bin`; SDK tests pass
those exact bytes as the live SPKI. The point of the fixture is to
verify the algorithm, not to verify that any particular live endpoint is
trustworthy.

## Mock workload

`cmd/mock-workload` builds an HTTPS server that issues a fresh ECDSA-P256
TLS cert at startup, then serves a synthetic `tresor.attestation/v1`
envelope whose `REPORT_DATA` binds to the live TLS SPKI. It also exposes
a stub `/v1/models` and `/v1/chat/completions` so the OpenAI-style
example can drive it.

```bash
cd conformance
go build ./cmd/mock-workload
mkdir -p /tmp/tresor-mock
./mock-workload -addr 127.0.0.1:18443 -state-dir /tmp/tresor-mock
```

The state directory receives:

- `release-root.pub` — raw-hex Ed25519 release-root pubkey (SDK bundled format)
- `release-root.pub.pem` — same key as PEM (for the Go SDK)
- `tls.crt` — the server's TLS leaf cert (used as a CA bundle)

The `examples-live` CI workflow uses this binary so the three SDK
examples (`node-fetch`, `node-openai`, `python-httpx`) run end-to-end on
every PR with no live fleet required.
