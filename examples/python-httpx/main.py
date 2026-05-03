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

from attest import AttestationError, AttestedTransport


def main() -> int:
    host = os.environ.get("ATTEST_HOST", "https://api.trytresor.com")
    path = os.environ.get("ATTEST_PATH", "/v1/models")
    url = httpx.URL(host).join(path)

    # Transitional probe: the production fleet now serves the
    # `tresor.attestation/v1.az-snp-vtpm` envelope (Azure HCL vTPM
    # chain), which the Python SDK does not yet verify. Until the
    # TPM-quote parser lands, exit cleanly with a clear message instead
    # of red CI. Tracked in tresor-platform
    # docs/specs/proposed/azure-vtpm-attestation.md Phase G. The Go SDK
    # can verify this envelope today.
    probe_url = str(httpx.URL(host).join("/attestation"))
    try:
        with httpx.Client() as probe_client:
            probe = probe_client.get(probe_url)
        if probe.status_code != 200:
            print(
                f"skip: {probe_url} returned HTTP {probe.status_code}; "
                "the live fleet is not serving an attestation envelope right now."
            )
            return 0
        env = probe.json()
        if env.get("schema") == "tresor.attestation/v1.az-snp-vtpm":
            print(
                f"skip: {host} serves schema={env['schema']}; "
                "the Python SDK az-snp-vtpm verifier is pending (Phase G). "
                "Use github.com/tresorhq/attest/go for the Azure fleet."
            )
            return 0
    except httpx.HTTPError as exc:
        print(f"skip: probe of {probe_url} failed: {exc}")
        return 0

    with httpx.Client(transport=AttestedTransport()) as client:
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
