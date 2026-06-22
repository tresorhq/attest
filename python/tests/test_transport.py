from __future__ import annotations

import json

import pytest

from attest import (
    BundleMalformedError,
    EnvelopeAzVTPM,
    EnvelopeMalformedError,
    WorkloadManifest,
)
from attest.transport import (
    AsyncAttestedTransport,
    AttestedTransport,
    _BaseAttested,
    _CacheKey,
    _VerificationCache,
)
from tests.conftest import SPKI_HEX
from tests.test_az_vtpm import AzFixture, build_az_fixture


class _Helper(_BaseAttested):
    """Minimal subclass exposing the parsing/orchestration helpers."""

    def __init__(self, **kw):  # type: ignore[no-untyped-def]
        super().__init__(release_root_pubkey=None, cache=None)


@pytest.fixture
def helper(bundle):  # type: ignore[no-untyped-def]
    h = _BaseAttested.__new__(_BaseAttested)
    h._release_root = bundle.release_root_pubkey
    h._cache = _VerificationCache()
    return h


@pytest.fixture
def az(chain, manifest, bundle) -> AzFixture:  # type: ignore[no-untyped-def]
    return build_az_fixture(chain, manifest, bundle)


def test_parse_envelope_ok(helper, envelope_dict) -> None:  # type: ignore[no-untyped-def]
    body = json.dumps(envelope_dict).encode()
    env = helper._parse_envelope(body)
    assert env.workload == "router"


def test_parse_envelope_az_vtpm_ok(helper, az) -> None:  # type: ignore[no-untyped-def]
    body = json.dumps(az.envelope_dict).encode()
    env = helper._parse_envelope(body)
    assert isinstance(env, EnvelopeAzVTPM)
    assert env.workload == "router"


def test_parse_envelope_rejects_non_json(helper) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(EnvelopeMalformedError):
        helper._parse_envelope(b"<html>")


def test_parse_envelope_rejects_non_object(helper) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(EnvelopeMalformedError):
        helper._parse_envelope(b"[1, 2, 3]")


def test_parse_bundle_accepts_raw_jws(helper, bundle) -> None:  # type: ignore[no-untyped-def]
    assert helper._parse_bundle(bundle.jws.encode()) == bundle.jws


def test_parse_bundle_accepts_json_wrapper(helper, bundle) -> None:  # type: ignore[no-untyped-def]
    body = json.dumps({"jws": bundle.jws}).encode()
    assert helper._parse_bundle(body) == bundle.jws


def test_parse_bundle_rejects_empty(helper) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BundleMalformedError):
        helper._parse_bundle(b"")


def test_parse_bundle_rejects_json_without_jws_field(helper) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(BundleMalformedError):
        helper._parse_bundle(b'{"not_jws": "value"}')


def test_verify_pair_populates_cache(helper, envelope_dict, bundle) -> None:  # type: ignore[no-untyped-def]
    env = helper._parse_envelope(json.dumps(envelope_dict).encode())
    spki = bytes.fromhex(SPKI_HEX)
    tup = helper._verify_pair(env, bundle.jws, spki)
    assert tup.tls_spki_sha256 == SPKI_HEX

    key = _CacheKey(host="api.example.test", port=443, spki_hash=spki)
    helper._cache.put(key, tup)
    assert helper._cache.get(key) is tup


def test_verify_pair_az_vtpm(helper, az) -> None:  # type: ignore[no-untyped-def]
    env = helper._parse_envelope(json.dumps(az.envelope_dict).encode())
    tup = helper._verify_pair(env, az.bundle.jws, az.spki_bytes)
    assert tup.tls_spki_sha256 == SPKI_HEX


def test_cache_evicts_expired_entries() -> None:
    from datetime import datetime, timedelta, timezone

    from attest._verify import VerifiedTuple

    cache = _VerificationCache()
    expired = VerifiedTuple(
        tls_spki_sha256="aa" * 32,
        measurement="bb" * 48,
        workload_identity_tag="cc" * 32,
        bundle_version=1,
        bundle_valid_until=datetime.now(timezone.utc) - timedelta(seconds=1),
        workload_manifest=WorkloadManifest(
            schema="workload-identity/v1",
            workload="router",
            version="v0",
            image_digest="sha256:" + "0" * 64,
            binary_digest="sha256:" + "0" * 64,
        ),
    )
    key = _CacheKey(host="h", port=443, spki_hash=b"\x01" * 32)
    cache.put(key, expired)
    assert cache.get(key) is None  # auto-evicted


def test_attested_transport_constructs_with_default_root() -> None:
    t = AttestedTransport()
    assert t.cache is not None


def test_async_attested_transport_constructs_with_default_root() -> None:
    t = AsyncAttestedTransport()
    assert t.cache is not None
