# attest (Python)

[![PyPI](https://img.shields.io/pypi/v/tresorhq-attest.svg)](https://pypi.org/project/tresorhq-attest/)
[![Python](https://img.shields.io/pypi/pyversions/tresorhq-attest.svg)](https://pypi.org/project/tresorhq-attest/)
[![License](https://img.shields.io/pypi/l/tresorhq-attest.svg)](https://github.com/tresorhq/attest/blob/main/LICENSE)

The Python SDK for **Tresor Attestation**. Drop in an `httpx` transport
that verifies, on every request, that the HTTPS endpoint you're calling
really is the exact binary running inside an AMD SEV-SNP confidential VM
— before any request data leaves your process.

Works out of the box with `httpx`, the OpenAI Python SDK, and anything else
that accepts a custom `httpx` transport.

## Install

```bash
pip install tresorhq-attest
```

## Usage

```python
import httpx
from attest import AttestedTransport

client = httpx.Client(transport=AttestedTransport())
resp = client.get("https://api.tresor.co/v1/models")
```

With the OpenAI SDK:

```python
import httpx
from openai import OpenAI
from attest import AttestedTransport

openai = OpenAI(
    base_url="https://api.tresor.co/v1",
    http_client=httpx.Client(transport=AttestedTransport()),
)
```

If verification fails (wrong measurement, expired bundle, MitM proxy,
etc.) the call raises an `AttestationError` subclass before any
application data is exchanged.

## How the request is protected

Verification runs **before** your request is sent, on a separate
connection. Your request then travels on a connection whose TLS handshake
is checked against the verified key: a server presenting any other key is
refused during the handshake, before a byte of the request is written. If
the host's certificate rotates, the transport verifies once more.

Options:

- `release_root_pubkey` — pin a different release-root key. Accepts a
  `cryptography` `Ed25519PublicKey`, the raw 32 bytes, or the contents of
  a key file (hex or PEM), e.g. `Path("release-root.pub").read_bytes()`.
- `verify` — `True` (default) or the path of a CA bundle, for a deployment
  behind a private CA. An `SSLContext` or `False` is refused: the transport
  needs two contexts and must be able to check the peer key.
- `ssl_context_factory` — a function returning a fresh `ssl.SSLContext`,
  for TLS settings `verify` cannot express.

## What is verified

Before the first request to a host, the transport:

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
from attest import Envelope, verify, load_bundled_release_root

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
