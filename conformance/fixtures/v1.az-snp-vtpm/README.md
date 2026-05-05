# v1.az-snp-vtpm conformance fixture

> **Status:** placeholder. The fixture artifacts in this directory are
> populated by capturing a single envelope from a live Azure SEV-SNP CVM
> running the production workload (e.g. `chat.fleet.tresor.co`).

The Go / Python / TypeScript SDKs all carry an `az_vtpm_conformance`
test that loads this fixture if present and **skips** if not. So missing
artifacts here do not break CI; capturing them later turns the test on.

## Files (capture procedure)

This directory is the cross-language equivalent of `../v1/`, but for the
`tresor.attestation/v1.az-snp-vtpm` schema. Once captured, it must
contain:

| File                   | Contents                                                                  |
| ---------------------- | ------------------------------------------------------------------------- |
| `envelope.json`        | The raw `GET /attestation` JSON response.                                 |
| `bundle.jws`           | The compact-JWS body of `envelope.trust_bundle_url`.                      |
| `release-root.pub.pem` | The pinned release-root Ed25519 public key (PEM, SubjectPublicKeyInfo).   |
| `live_tls_spki.bin`    | Raw 32 bytes: SHA-256 of the TLS leaf SubjectPublicKeyInfo at fetch time. |
| `expected.json`        | Reference values to assert against (see schema below).                    |

`expected.json` schema:

```json
{
  "now":                       "<RFC3339 instant inside bundle validity>",
  "tls_spki_sha256":           "<lowercase hex>",
  "measurement":               "<lowercase hex, 96 chars>",
  "workload_identity_tag":     "<lowercase hex, 64 chars>",
  "bundle_version":            <int>,
  "bundle_valid_until":        "<RFC3339>",
  "workload_manifest_workload":"<workload name>",
  "workload_manifest_version": "<semver-ish>"
}
```

## Capture script

A capture helper lives at `conformance/cmd/capture-az-vtpm/` (TBD —
populate when ready). Until then, the fields can be obtained from a
running deployment with `tresor-verify`:

```bash
TRESOR_HOST=https://chat.fleet.tresor.co \
  go run github.com/tresorhq/zero/cmd/tresor-verify@latest \
  --capture-fixture ./conformance/fixtures/v1.az-snp-vtpm
```
