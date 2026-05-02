"""Smoke test for the tresorhq-attest httpx transport.

Usage:
    python main.py
    ATTEST_HOST=https://api.trytresor.com python main.py
    ATTEST_PATH=/v1/models python main.py
"""

from __future__ import annotations

import os
import sys

import httpx

from attest import AttestationError, AttestedTransport


def main() -> int:
    host = os.environ.get("ATTEST_HOST", "https://api-test.fleet.trytresor.com")
    path = os.environ.get("ATTEST_PATH", "/v1/models")
    url = httpx.URL(host).join(path)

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
