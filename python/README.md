# tresor-attest (Python)

[![PyPI](https://img.shields.io/pypi/v/tresor-attest.svg)](https://pypi.org/project/tresor-attest/)
[![Python](https://img.shields.io/pypi/pyversions/tresor-attest.svg)](https://pypi.org/project/tresor-attest/)
[![License](https://img.shields.io/pypi/l/tresor-attest.svg)](https://github.com/tresorhq/tresor-attest/blob/main/LICENSE)

Verifier and `httpx` transport for the Tresor [attested-API-pinning
protocol][spec]. Pin your client's HTTPS traffic to a specific binary
running in an AMD SEV-SNP confidential VM.

[spec]: https://github.com/tresorhq/platform/blob/main/docs/specs/proposed/attested-api-pinning.md

## Install

```bash
pip install tresor-attest
```

## Usage

```python
import httpx
from tresor_attest import AttestedTransport

client = httpx.Client(transport=AttestedTransport())
resp = client.get("https://api.trytresor.com/v1/models")
```

With the OpenAI SDK:

```python
import httpx
from openai import OpenAI
from tresor_attest import AttestedTransport

openai = OpenAI(
    base_url="https://api.trytresor.com/v1",
    http_client=httpx.Client(transport=AttestedTransport()),
)
```

If verification fails (wrong measurement, expired bundle, MitM proxy,
etc.) the call raises an `AttestationError` subclass before any
application data is exchanged.

## What is verified

On the first request per `(host, TLS cert)`, the transport:

1. fetches `GET /attestation` from the host
2. fetches the JWS at `trust_bundle_url`
3. verifies the JWS against the pinned release root key (bundled with
   the package; override via `AttestedTransport(release_root_pubkey=...)`)
4. verifies the VCEK certificate chain up to the AMD root in the bundle
5. verifies the SNP report's ECDSA-P384 signature against the VCEK leaf
6. checks `MEASUREMENT`, `workload_identity_tag`, and `REPORTED_TCB`
   against the bundle's allowlists/floor
7. checks `REPORT_DATA[0:32] == SHA-256(tls_spki || workload_identity_tag)`
8. checks the live TLS SubjectPublicKeyInfo SHA-256 matches the envelope

The verified tuple is cached until the TLS cert rotates or the bundle
expires.

## Lower-level API

```python
from tresor_attest import Envelope, verify, load_bundled_release_root

envelope = Envelope.from_dict(json.loads(http_response_body))
tuple_ = verify(
    envelope=envelope,
    bundle_jws=bundle_jws_string,
    release_root_pubkey=load_bundled_release_root(),
    live_tls_spki=spki_sha256_bytes,
)
```

## Development

```bash
pip install -e ".[dev]"
pytest
ruff check
mypy
```

## License

[Apache-2.0](LICENSE).
