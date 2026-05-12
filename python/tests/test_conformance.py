"""Cross-SDK conformance test.

Loads the byte-identical fixtures committed at
``<repo-root>/conformance/fixtures/v1`` and verifies them with the
Python SDK. The Go and TypeScript SDKs run an analogous test on the
same bytes; if any of the three diverges from spec §9.2 its
conformance test fails.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from attest import Envelope, verify

CONFORMANCE_ROOT = Path(__file__).resolve().parents[2] / "conformance" / "fixtures"
CONFORMANCE_DIR = CONFORMANCE_ROOT / "v1"
CONFORMANCE_DIR_DELEGATED = CONFORMANCE_ROOT / "v1.delegated"
CONFORMANCE_DIR_SIGTRANSFORM = CONFORMANCE_ROOT / "v1.sigtransform"


@pytest.mark.parametrize(
    "fixture_dir",
    [
        pytest.param(CONFORMANCE_DIR, id="v1"),
        pytest.param(CONFORMANCE_DIR_DELEGATED, id="v1.delegated"),
        pytest.param(CONFORMANCE_DIR_SIGTRANSFORM, id="v1.sigtransform"),
    ],
)
def test_conformance_v1(fixture_dir: Path) -> None:
    if not fixture_dir.exists():
        pytest.skip(f"conformance fixtures not present at {fixture_dir}")
    envelope_dict = json.loads((fixture_dir / "envelope.json").read_text())
    bundle_jws = (fixture_dir / "bundle.jws").read_text().strip()
    release_root_pub = load_pem_public_key(
        (fixture_dir / "release-root.pub.pem").read_bytes()
    )
    live_tls_spki = (fixture_dir / "live_tls_spki.bin").read_bytes()
    expected = json.loads((fixture_dir / "expected.json").read_text())

    now = datetime.fromisoformat(expected["now"].replace("Z", "+00:00"))

    env = Envelope.from_dict(envelope_dict)
    got = verify(env, bundle_jws, release_root_pub, live_tls_spki, now=now)

    assert got.tls_spki_sha256 == expected["tls_spki_sha256"]
    assert got.measurement == expected["measurement"]
    assert got.workload_identity_tag == expected["workload_identity_tag"]
    assert got.bundle_version == expected["bundle_version"]
    assert got.workload_manifest.version == expected["workload_manifest_version"]
    assert got.workload_manifest.workload == expected["workload_manifest_workload"]
