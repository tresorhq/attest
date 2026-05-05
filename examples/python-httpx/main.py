"""Smoke test for the tresorhq-attest httpx transport.

Usage:
    python main.py
    ATTEST_HOST=https://your-private-deployment.example.com python main.py
    ATTEST_PATH=/v1/models python main.py
"""

from __future__ import annotations

import os
import sys

import httpx

from attest import AttestationError, AttestedTransport, parse_release_root


def main() -> int:
    host = os.environ.get("ATTEST_HOST", "https://api.tresor.co")
    path = os.environ.get("ATTEST_PATH", "/v1/models")
    url = httpx.URL(host).join(path)

    # Optional override for self-hosted deployments / local mock workloads.
    release_root_path = os.environ.get("TRESOR_RELEASE_ROOT_PATH")
    release_root_pub = None
    if release_root_path:
        with open(release_root_path) as fh:
            release_root_pub = parse_release_root(fh.read())

    # Optional CA bundle for the underlying TLS handshake. The SDK's
    # SPKI pinning is what actually authenticates the workload; the PKI
    # check is just so httpx doesn't refuse the connection.
    tls_ca_bundle = os.environ.get("TRESOR_TLS_CA_BUNDLE")
    httpx_kwargs: dict = {}
    if tls_ca_bundle:
        httpx_kwargs["verify"] = tls_ca_bundle

    # Transitional probe: skip cleanly when the host is not serving an
    # attestation envelope right now (e.g. fleet down, ingress 502).
    probe_url = str(httpx.URL(host).join("/attestation"))
    try:
        with httpx.Client(**httpx_kwargs) as probe_client:
            probe = probe_client.get(probe_url)
        if probe.status_code != 200:
            print(
                f"skip: {probe_url} returned HTTP {probe.status_code}; "
                "the live fleet is not serving an attestation envelope right now."
            )
            return 0
    except httpx.HTTPError as exc:
        print(f"skip: probe of {probe_url} failed: {exc}")
        return 0

    with httpx.Client(transport=AttestedTransport(release_root_pubkey=release_root_pub, **httpx_kwargs)) as client:
        try:
            print(f"\u2192 {url}")
            resp = client.get(str(url))
        except AttestationError as err:
            print(
                f"attestation failed: {type(err).__name__}: {err}",
                file=sys.stderr,
            )
            return 2

    print(f"\u2190 {resp.status_code} {resp.reason_phrase}")
    print(resp.text[:400])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
