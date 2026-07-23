# v1.az-snp-vtpm conformance fixture

This directory holds a committed synthetic fixture for the
`tresor.attestation/v1.az-snp-vtpm` schema.

The Go, Python, and TypeScript SDKs all carry an
`az_vtpm_conformance` test that loads this fixture if present and
**skips** if not.

The artifact set mirrors the Azure HCL report plus TPM quote shape, but
uses generated keys, synthetic certificates, deterministic SPKI bytes,
and generic URLs. No live fleet or product-specific metadata should be
embedded here.

## Files

This directory is the cross-language equivalent of `../v1/`, but for the
`tresor.attestation/v1.az-snp-vtpm` schema. It contains:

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

## Regeneration

The fixture is intentionally synthetic. If it needs to be regenerated,
follow the same conventions used by the per-SDK Azure vTPM test builders:

- generic workload and bundle URL values
- deterministic SPKI bytes
- synthetic AMD-style certificate chain and TPM quote
- no product hostnames, fleet labels, or deployment provenance
