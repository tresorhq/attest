"""``httpx`` transport that pins requests to attested Tresor endpoints.

On first use against a host, the transport:

1. fetches ``GET <scheme>://<host>/attestation``
2. fetches the JWS at ``trust_bundle_url``
3. runs the spec §9.2 verifier (see :func:`attest.verify`)
4. caches the verified tuple keyed on ``(host, tls_spki_sha256)``

On subsequent requests the live TLS certificate's
``SubjectPublicKeyInfo`` SHA-256 is compared against the cache. A
mismatch (cert rotation, MitM, downgrade) re-runs the verifier.

If verification fails the connection is refused with an
:class:`AttestationError` subclass.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol, cast

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509 import load_der_x509_certificate

from ._az_vtpm import verify_az_vtpm
from ._envelope import (
    ENVELOPE_SCHEMA_V1,
    ENVELOPE_SCHEMA_V1_AZ_VTPM,
    Envelope,
    EnvelopeAzVTPM,
)
from ._errors import (
    AttestationError,
    BundleMalformedError,
    EnvelopeMalformedError,
    SchemaMismatchError,
    SPKIMismatchError,
)
from ._release_root import load_bundled_release_root
from ._verify import VerifiedTuple, verify

ATTESTATION_PATH = "/attestation"
ParsedEnvelope = Envelope | EnvelopeAzVTPM


class _SupportsPeerCert(Protocol):
    def getpeercert(self, binary_form: bool = False) -> bytes | None: ...


@dataclass(frozen=True, slots=True)
class _CacheKey:
    host: str
    port: int
    spki_hash: bytes


class _VerificationCache:
    """Thread-safe cache of successful verifications.

    Keyed on ``(host, port, tls_spki_sha256)`` — i.e. cert-rotated hosts
    re-verify automatically.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[_CacheKey, VerifiedTuple] = {}

    def get(self, key: _CacheKey) -> VerifiedTuple | None:
        with self._lock:
            tup = self._entries.get(key)
            if tup is None:
                return None
            if tup.bundle_valid_until <= datetime.now(timezone.utc):
                self._entries.pop(key, None)
                return None
            return tup

    def put(self, key: _CacheKey, tup: VerifiedTuple) -> None:
        with self._lock:
            self._entries[key] = tup

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


class _BaseAttested:
    """Shared verification machinery for the sync/async transports."""

    def __init__(
        self,
        *,
        release_root_pubkey: Ed25519PublicKey | None,
        cache: _VerificationCache | None,
    ) -> None:
        self._release_root = release_root_pubkey or load_bundled_release_root()
        self._cache = cache or _VerificationCache()

    @property
    def cache(self) -> _VerificationCache:
        return self._cache

    @staticmethod
    def _spki_hash_from_response(response: httpx.Response) -> bytes:
        """Return the SHA-256 of the leaf TLS cert's SubjectPublicKeyInfo."""
        ext = response.extensions
        ssl_obj = ext.get("network_stream")
        # httpx exposes the peer cert chain via the underlying network
        # stream. We try a few possible attribute paths to stay
        # compatible with httpx 0.27+.
        cert_der: bytes | None = None
        if ssl_obj is not None:
            inner = getattr(ssl_obj, "get_extra_info", None)
            if callable(inner):
                ssl_object = inner("ssl_object")
                if ssl_object is not None:
                    # ssl_object exposes the peercert in DER form via getpeercert(True)
                    try:
                        cert_der = cast(_SupportsPeerCert, ssl_object).getpeercert(True)
                    except Exception:  # pragma: no cover - defensive
                        cert_der = None
        if cert_der is None:
            raise SPKIMismatchError(
                "could not extract peer TLS certificate from httpx response; "
                "AttestedTransport requires HTTPS and a TLS-aware backend"
            )
        cert = load_der_x509_certificate(cert_der)
        spki = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return hashlib.sha256(spki).digest()

    @staticmethod
    def _attestation_request(target: httpx.Request) -> httpx.Request:
        url = target.url.copy_with(path=ATTESTATION_PATH, query=None, fragment=None)
        return httpx.Request("GET", url, headers={"Accept": "application/json"})

    @staticmethod
    def _bundle_request(envelope: ParsedEnvelope) -> httpx.Request:
        return httpx.Request(
            "GET",
            envelope.trust_bundle_url,
            headers={"Accept": "application/jose"},
        )

    @staticmethod
    def _parse_envelope(body: bytes) -> ParsedEnvelope:
        try:
            raw = json.loads(body)
        except json.JSONDecodeError as exc:
            raise EnvelopeMalformedError(f"attestation response not JSON: {exc}") from exc
        if not isinstance(raw, Mapping):
            raise EnvelopeMalformedError("attestation response is not a JSON object")

        schema = raw.get("schema")
        if schema == ENVELOPE_SCHEMA_V1:
            return Envelope.from_dict(raw)
        if schema == ENVELOPE_SCHEMA_V1_AZ_VTPM:
            return EnvelopeAzVTPM.from_dict(raw)
        raise SchemaMismatchError(
            f"unknown envelope schema {schema!r} "
            f"(supported: {ENVELOPE_SCHEMA_V1!r}, {ENVELOPE_SCHEMA_V1_AZ_VTPM!r})"
        )

    @staticmethod
    def _parse_bundle(body: bytes) -> str:
        # Bundle endpoint can return either the raw JWS string or a JSON
        # document with a ``jws`` field — accept both.
        text = body.decode("utf-8", errors="strict").strip()
        if not text:
            raise BundleMalformedError("trust bundle response is empty")
        if text.startswith("{"):
            try:
                obj = json.loads(text)
            except json.JSONDecodeError as exc:
                raise BundleMalformedError(f"trust bundle JSON: {exc}") from exc
            jws = obj.get("jws") if isinstance(obj, Mapping) else None
            if not isinstance(jws, str):
                raise BundleMalformedError("trust bundle JSON missing string 'jws' field")
            return jws.strip()
        return text

    def _verify_pair(
        self,
        envelope: ParsedEnvelope,
        bundle_jws: str,
        live_spki_hash: bytes,
    ) -> VerifiedTuple:
        if isinstance(envelope, EnvelopeAzVTPM):
            return verify_az_vtpm(
                envelope=envelope,
                bundle_jws=bundle_jws,
                release_root_pubkey=self._release_root,
                live_tls_spki=live_spki_hash,
            )

        return verify(
            envelope=envelope,
            bundle_jws=bundle_jws,
            release_root_pubkey=self._release_root,
            live_tls_spki=live_spki_hash,
        )


class AttestedTransport(httpx.HTTPTransport, _BaseAttested):
    """Synchronous ``httpx`` transport that enforces attestation pinning.

    Example::

        from attest import AttestedTransport
        client = httpx.Client(transport=AttestedTransport())
        client.get("https://api.tresor.co/v1/models")

    Args:
        release_root_pubkey: Override the bundled release root pubkey.
            ``None`` (default) uses the key shipped with this version of
            the package.
        cache: Inject a custom :class:`_VerificationCache`; mainly useful
            for tests.
        **httpx_kwargs: Forwarded to :class:`httpx.HTTPTransport`.
    """

    def __init__(
        self,
        *,
        release_root_pubkey: Ed25519PublicKey | None = None,
        cache: _VerificationCache | None = None,
        **httpx_kwargs: Any,
    ) -> None:
        httpx.HTTPTransport.__init__(self, **httpx_kwargs)
        _BaseAttested.__init__(
            self,
            release_root_pubkey=release_root_pubkey,
            cache=cache,
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            raise AttestationError(
                f"AttestedTransport refuses non-HTTPS scheme: {request.url.scheme}"
            )

        # Issue the real request first so we have the live TLS cert. If
        # this is the first time we've seen this (host, spki) pair, run
        # the verifier; otherwise return the cached pass straight away.
        response = super().handle_request(request)
        try:
            spki_hash = self._spki_hash_from_response(response)
        except AttestationError:
            response.close()
            raise

        host = request.url.host
        port = request.url.port or 443
        key = _CacheKey(host=host, port=port, spki_hash=spki_hash)
        if self._cache.get(key) is not None:
            return response

        # First sighting of this cert — fetch envelope & bundle and verify.
        env_resp = super().handle_request(self._attestation_request(request))
        try:
            env_resp.read()
            envelope = self._parse_envelope(env_resp.content)
        finally:
            env_resp.close()

        bundle_resp = super().handle_request(self._bundle_request(envelope))
        try:
            bundle_resp.read()
            bundle_jws = self._parse_bundle(bundle_resp.content)
        finally:
            bundle_resp.close()

        verified = self._verify_pair(envelope, bundle_jws, spki_hash)
        self._cache.put(key, verified)
        return response


class AsyncAttestedTransport(httpx.AsyncHTTPTransport, _BaseAttested):
    """Asynchronous counterpart of :class:`AttestedTransport`."""

    def __init__(
        self,
        *,
        release_root_pubkey: Ed25519PublicKey | None = None,
        cache: _VerificationCache | None = None,
        **httpx_kwargs: Any,
    ) -> None:
        httpx.AsyncHTTPTransport.__init__(self, **httpx_kwargs)
        _BaseAttested.__init__(
            self,
            release_root_pubkey=release_root_pubkey,
            cache=cache,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            raise AttestationError(
                f"AsyncAttestedTransport refuses non-HTTPS scheme: {request.url.scheme}"
            )

        response = await super().handle_async_request(request)
        try:
            spki_hash = self._spki_hash_from_response(response)
        except AttestationError:
            await response.aclose()
            raise

        host = request.url.host
        port = request.url.port or 443
        key = _CacheKey(host=host, port=port, spki_hash=spki_hash)
        if self._cache.get(key) is not None:
            return response

        env_resp = await super().handle_async_request(self._attestation_request(request))
        try:
            await env_resp.aread()
            envelope = self._parse_envelope(env_resp.content)
        finally:
            await env_resp.aclose()

        bundle_resp = await super().handle_async_request(self._bundle_request(envelope))
        try:
            await bundle_resp.aread()
            bundle_jws = self._parse_bundle(bundle_resp.content)
        finally:
            await bundle_resp.aclose()

        verified = self._verify_pair(envelope, bundle_jws, spki_hash)
        self._cache.put(key, verified)
        return response


__all__ = ["AsyncAttestedTransport", "AttestedTransport"]
