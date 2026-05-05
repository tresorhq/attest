"""Cross-SDK conformance test for the v1.az-snp-vtpm schema.

Loads the byte-identical fixtures committed at
``<repo-root>/conformance/fixtures/v1.az-snp-vtpm`` and verifies them
with the Python SDK. SKIPS cleanly if the fixture has not yet been
captured from a live Azure CVM deployment.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from attest import EnvelopeAzVTPM, verify_az_vtpm

CONFORMANCE_DIR = (
    Path(__file__).resolve().parents[2] / "conformance" / "fixtures" / "v1.az-snp-vtpm"
)

_REQUIRED = (
    "envelope.json",
    "bundle.jws",
    "release-root.pub.pem",
    "live_tls_spki.bin",
    "expected.json",
)


def _have_fixture() -> bool:
    return all((CONFORMANCE_DIR / f).exists() for f in _REQUIRED)


@pytest.mark.skipif(
    not _have_fixture(),
    reason=(
        f"v1.az-snp-vtpm conformance fixture not captured yet; "
        f"see {CONFORMANCE_DIR}/README.md"
    ),
)
def test_conformance_v1_az_vtpm() -> None:
    envelope_dict = json.loads((CONFORMANCE_DIR / "envelope.json").read_text())
    bundle_jws = (CONFORMANCE_DIR / "bundle.jws").read_text().strip()
    release_root_pub = load_pem_public_key(
        (CONFORMANCE_DIR / "release-root.pub.pem").read_bytes()
    )
    live_tls_spki = (CONFORMANCE_DIR / "live_tls_spki.bin").read_bytes()
    expected = json.loads((CONFORMANCE_DIR / "expected.json").read_text())

    now = datetime.fromisoformat(expected["now"].replace("Z", "+00:00"))

    env = EnvelopeAzVTPM.from_dict(envelope_dict)
    got = verify_az_vtpm(env, bundle_jws, release_root_pub, live_tls_spki, now=now)

    assert got.tls_spki_sha256 == expected["tls_spki_sha256"]
    assert got.measurement == expected["measurement"]
    assert got.workload_identity_tag == expected["workload_identity_tag"]
    assert got.bundle_version == expected["bundle_version"]
    assert got.workload_manifest.version == expected["workload_manifest_version"]
    assert got.workload_manifest.workload == expected["workload_manifest_workload"]
