# node-fetch example

Plain `createAttestedFetch` against a Tresor fleet host.

## Run

```bash
# Build the SDK first (only needed once / after SDK changes):
(cd ../../typescript && pnpm install && pnpm build)

pnpm install
pnpm start
```

Or against a different host:

```bash
ATTEST_HOST=https://your-private-deployment.example.com pnpm start
```

## Expected output (success)

```
→ https://api.trytresor.com/v1/models
← 200 OK
{ "data": [ ... ] }

verification cache size: 1 entry(ies)
```

## Expected output (verification failure)

If the host serves a stale measurement, an MitM proxy is in the path, the
trust bundle is expired, or the TLS SPKI doesn't match the envelope, the
script exits with code `2` and prints the typed error class:

```
attestation failed: MeasurementNotAllowedError: measurement … not in allowlist
```

No application data is read in that case.
