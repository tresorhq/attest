from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from attest import (
    AttestationError,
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
from tests.conftest import SPKI_HEX, build_snp_report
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


# ── End to end against a local TLS server ──────────────────────────────


class _LocalServer:
    """HTTPS server on localhost with a self-signed certificate.

    Records every request it receives, so a test can assert what did and
    did not reach it.
    """

    def __init__(self, tmp_path) -> None:  # type: ignore[no-untyped-def]
        import http.server
        import ssl
        import threading

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256())
        )
        self.ca_file = str(tmp_path / "ca.pem")
        key_file = str(tmp_path / "key.pem")
        (tmp_path / "ca.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (tmp_path / "key.pem").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        self.spki_hex = hashlib.sha256(
            key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        ).hexdigest()
        self.received: list[tuple[str, str, bytes]] = []
        self.documents: dict[str, bytes] = {}
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args) -> None:  # type: ignore[no-untyped-def]
                pass

            def _reply(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                server.received.append((self.command, self.path, body))
                doc = server.documents.get(self.path)
                payload = doc if doc is not None else b"ok"
                known = doc is not None or self.path.startswith("/v1/")
                self.send_response(200 if known else 404)
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _reply

        self._httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        # A client that refuses the handshake is expected here, not an error.
        self._httpd.handle_error = lambda *args: None  # type: ignore[method-assign]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.ca_file, key_file)
        self._httpd.socket = ctx.wrap_socket(self._httpd.socket, server_side=True)
        self.url = f"https://localhost:{self._httpd.server_address[1]}"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def ssl_context(self):  # type: ignore[no-untyped-def]
        import ssl

        return ssl.create_default_context(cafile=self.ca_file)

    def paths(self) -> list[str]:
        return [path for _, path, _ in self.received]

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def server(tmp_path):  # type: ignore[no-untyped-def]
    srv = _LocalServer(tmp_path)
    yield srv
    srv.close()


def _attest_server(server: _LocalServer, chain, manifest, bundle) -> None:  # type: ignore[no-untyped-def]
    """Make ``server`` serve a valid envelope and bundle for its own TLS key."""
    report = build_snp_report(chain, spki_hex=server.spki_hex, tag_hex=manifest.tag_hex)
    server.documents["/attestation"] = json.dumps(
        {
            "schema": "tresor.attestation/v1",
            "workload": "router",
            "snp_report_b64": base64.b64encode(report.raw).decode("ascii"),
            "vcek_chain_pem": chain.chain_pem,
            "tls_spki_sha256": server.spki_hex,
            "workload_identity_tag": manifest.tag_hex,
            "workload_identity_manifest_jws": manifest.jws,
            "trust_bundle_url": f"{server.url}/bundle",
            "issued_at": "2026-01-01T00:00:00Z",
            "max_age_seconds": 600,
        }
    ).encode()
    server.documents["/bundle"] = bundle.jws.encode()


SECRET = b"confidential manuscript"


def test_nothing_is_sent_to_a_host_that_fails_attestation(server) -> None:  # type: ignore[no-untyped-def]
    transport = AttestedTransport(ssl_context_factory=server.ssl_context)
    with httpx.Client(transport=transport) as client, pytest.raises(AttestationError):
        client.post(f"{server.url}/v1/chat/completions", content=SECRET)
    assert server.paths() == ["/attestation"]


async def test_async_nothing_is_sent_to_a_host_that_fails_attestation(server) -> None:  # type: ignore[no-untyped-def]
    transport = AsyncAttestedTransport(ssl_context_factory=server.ssl_context)
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(AttestationError):
            await client.post(f"{server.url}/v1/chat/completions", content=SECRET)
    assert server.paths() == ["/attestation"]


def test_request_is_sent_once_the_host_is_verified(server, chain, manifest, bundle) -> None:  # type: ignore[no-untyped-def]
    _attest_server(server, chain, manifest, bundle)
    transport = AttestedTransport(
        release_root_pubkey=bundle.release_root_pubkey,
        ssl_context_factory=server.ssl_context,
    )
    with httpx.Client(transport=transport) as client:
        assert client.post(f"{server.url}/v1/chat/completions", content=SECRET).status_code == 200
        assert client.get(f"{server.url}/v1/models").status_code == 200
    # Verified first, then sent; the second request reuses the verification.
    assert server.paths() == ["/attestation", "/bundle", "/v1/chat/completions", "/v1/models"]
    assert server.received[2][2] == SECRET


async def test_async_request_is_sent_once_the_host_is_verified(  # type: ignore[no-untyped-def]
    server, chain, manifest, bundle
) -> None:
    _attest_server(server, chain, manifest, bundle)
    transport = AsyncAttestedTransport(
        release_root_pubkey=bundle.release_root_pubkey,
        ssl_context_factory=server.ssl_context,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        resp = await client.post(f"{server.url}/v1/chat/completions", content=SECRET)
    assert resp.status_code == 200
    assert server.paths() == ["/attestation", "/bundle", "/v1/chat/completions"]


def test_a_host_whose_key_changed_is_refused_in_the_handshake(  # type: ignore[no-untyped-def]
    server, chain, manifest, bundle
) -> None:
    # The host was verified with another TLS key earlier; it now presents a
    # key that does not pass attestation.
    _attest_server(server, chain, manifest, bundle)
    transport = AttestedTransport(
        release_root_pubkey=bundle.release_root_pubkey,
        ssl_context_factory=server.ssl_context,
    )
    port = int(server.url.rsplit(":", 1)[1])
    transport._attest(httpx.Request("GET", server.url))
    verified = transport.cache.get(
        _CacheKey(host="localhost", port=port, spki_hash=bytes.fromhex(server.spki_hex))
    )
    assert verified is not None
    transport.cache.clear()
    transport.cache.put(_CacheKey(host="localhost", port=port, spki_hash=b"\x01" * 32), verified)
    server.documents.clear()
    server.received.clear()

    with httpx.Client(transport=transport) as client, pytest.raises(AttestationError):
        client.post(f"{server.url}/v1/chat/completions", content=SECRET)
    assert server.paths() == ["/attestation"]


def test_reverification_drops_connections_opened_under_the_old_pins(  # type: ignore[no-untyped-def]
    server, chain, manifest, bundle, monkeypatch
) -> None:
    _attest_server(server, chain, manifest, bundle)
    transport = AttestedTransport(
        release_root_pubkey=bundle.release_root_pubkey,
        ssl_context_factory=server.ssl_context,
    )
    closed: list[bool] = []
    real_close = httpx.HTTPTransport.close

    def recording_close(self: httpx.HTTPTransport) -> None:
        closed.append(self is transport)
        real_close(self)

    monkeypatch.setattr(httpx.HTTPTransport, "close", recording_close)
    with httpx.Client(transport=transport) as client:
        assert client.get(f"{server.url}/v1/models").status_code == 200
        # As when the bundle behind the pins expires.
        port = int(server.url.rsplit(":", 1)[1])
        key = _CacheKey("localhost", port, bytes.fromhex(server.spki_hex))
        stale = dataclasses.replace(
            transport.cache.get(key),  # type: ignore[type-var]
            bundle_valid_until=datetime.now(timezone.utc) - timedelta(seconds=1),
        )
        transport.cache.put(key, stale)
        closed.clear()
        assert client.get(f"{server.url}/v1/models").status_code == 200
    # The request pool was emptied before the new pins were set, and still works.
    assert closed[0] is True
    assert server.paths().count("/attestation") == 2


def test_verify_accepts_a_ca_bundle_path(server, chain, manifest, bundle) -> None:  # type: ignore[no-untyped-def]
    _attest_server(server, chain, manifest, bundle)
    transport = AttestedTransport(
        release_root_pubkey=bundle.release_root_pubkey, verify=server.ca_file
    )
    with httpx.Client(transport=transport) as client:
        assert client.get(f"{server.url}/v1/models").status_code == 200


def test_verify_refuses_values_that_cannot_be_pinned() -> None:
    import ssl

    for value in (False, ssl.create_default_context()):
        with pytest.raises(TypeError, match="ssl_context_factory"):
            AttestedTransport(verify=value)


async def test_async_a_host_whose_key_changed_is_refused_in_the_handshake(  # type: ignore[no-untyped-def]
    server, chain, manifest, bundle
) -> None:
    _attest_server(server, chain, manifest, bundle)
    transport = AsyncAttestedTransport(
        release_root_pubkey=bundle.release_root_pubkey,
        ssl_context_factory=server.ssl_context,
    )
    port = int(server.url.rsplit(":", 1)[1])
    await transport._attest(httpx.Request("GET", server.url))
    verified = transport.cache.get(
        _CacheKey(host="localhost", port=port, spki_hash=bytes.fromhex(server.spki_hex))
    )
    assert verified is not None
    transport.cache.clear()
    transport.cache.put(_CacheKey(host="localhost", port=port, spki_hash=b"\x01" * 32), verified)
    server.documents.clear()
    server.received.clear()

    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(AttestationError):
            await client.post(f"{server.url}/v1/chat/completions", content=SECRET)
    assert server.paths() == ["/attestation"]
