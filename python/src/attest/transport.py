"""``httpx`` transport that pins requests to attested Tresor endpoints.

Before the first request to a host is sent, the transport:

1. fetches ``GET https://<host>/attestation`` on a separate, unpinned
   connection and records that connection's TLS public key
2. fetches the JWS at ``trust_bundle_url``
3. runs the spec §9.2 verifier (see :func:`attest.verify`)
4. records the verified TLS key as a pin for that host

The caller's request then travels on a connection whose TLS handshake is
checked against those pins: a peer presenting any other key is refused
during the handshake, before a byte of the request is written. A changed
key (certificate rotation) triggers one fresh verification.

If verification fails the request is never sent and an
:class:`AttestationError` subclass is raised.
"""

from __future__ import annotations

import hashlib
import json
import ssl
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Protocol, cast

import httpx
from cryptography.hazmat.primitives import serialization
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
from ._release_root import ReleaseRootInput, load_release_root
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

    def _live(self) -> list[_CacheKey]:
        now = datetime.now(timezone.utc)
        return [k for k, tup in self._entries.items() if tup.bundle_valid_until > now]

    def has_host(self, host: str, port: int) -> bool:
        """Whether an unexpired verification exists for ``(host, port)``."""
        with self._lock:
            return any(k.host == host and k.port == port for k in self._live())

    def is_pinned(self, host: str | None, spki_hash: bytes) -> bool:
        """Whether ``spki_hash`` is a verified, unexpired TLS key for ``host``.

        The port is not part of the check: the TLS layer does not know it,
        and a peer that completes a handshake with this key holds the very
        key that was attested for the host.
        """
        with self._lock:
            return any(k.host == host and k.spki_hash == spki_hash for k in self._live())

    def knows_host(self, host: str, port: int) -> bool:
        """Whether ``(host, port)`` was verified before, even if that expired."""
        with self._lock:
            return any(k.host == host and k.port == port for k in self._entries)

    def drop_host(self, host: str, port: int) -> None:
        with self._lock:
            for k in [k for k in self._entries if k.host == host and k.port == port]:
                del self._entries[k]


class _PinRejected(ssl.SSLCertVerificationError):
    """The peer's TLS key is not a verified key for the host being contacted."""


def _spki_sha256(cert_der: bytes) -> bytes:
    spki = load_der_x509_certificate(cert_der).public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).digest()


def _pinned_ssl_context(
    ctx: ssl.SSLContext, is_pinned: Callable[[str | None, bytes], bool]
) -> ssl.SSLContext:
    """Make every handshake on ``ctx`` fail unless the peer key is pinned.

    The check runs when the handshake completes, which is before the HTTP
    layer can write anything: nothing reaches a peer that is not pinned.
    Both hooks are needed: blocking sockets use ``sslsocket_class``, asyncio
    and trio use ``sslobject_class``.
    """

    def check(peer: ssl.SSLSocket | ssl.SSLObject) -> None:
        cert_der = peer.getpeercert(True)
        if cert_der is None or not is_pinned(peer.server_hostname, _spki_sha256(cert_der)):
            raise _PinRejected("peer TLS key is not an attested key for this host")

    class _PinnedSocket(ssl.SSLSocket):
        def do_handshake(self, block: bool = False) -> None:
            super().do_handshake(block)
            check(self)

    class _PinnedObject(ssl.SSLObject):
        def do_handshake(self) -> None:
            super().do_handshake()
            check(self)

    ctx.sslsocket_class = _PinnedSocket
    ctx.sslobject_class = _PinnedObject
    return ctx


def _pin_rejected(exc: BaseException) -> bool:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        if isinstance(cur, _PinRejected):
            return True
        seen.add(id(cur))
        cur = cur.__cause__ or cur.__context__
    return False


def _split_ssl_kwargs(
    httpx_kwargs: dict[str, Any],
) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """Return ``(probe_context, pinned_context)`` for a new transport.

    The two connection pools need a context each, so a ready-made
    ``SSLContext`` cannot be accepted through ``verify``; a CA bundle path
    can, and anything else goes through ``ssl_context_factory``.
    """
    verify = httpx_kwargs.pop("verify", True)
    factory: Callable[[], ssl.SSLContext] | None = httpx_kwargs.pop("ssl_context_factory", None)
    if factory is None:
        if isinstance(verify, str):
            ca_file = verify

            def factory() -> ssl.SSLContext:
                return ssl.create_default_context(cafile=ca_file)

        elif verify is True:
            factory = httpx.create_ssl_context
        else:
            raise TypeError(
                "AttestedTransport accepts verify=True or a CA bundle path; for anything "
                "else pass ssl_context_factory=<function returning a new ssl.SSLContext>"
            )
    return factory(), factory()


class _BaseAttested:
    """Shared verification machinery for the sync/async transports."""

    def __init__(
        self,
        *,
        release_root_pubkey: ReleaseRootInput | None,
        cache: _VerificationCache | None,
    ) -> None:
        self._release_root = load_release_root(release_root_pubkey)
        self._cache = cache or _VerificationCache()
        # Set when a host's pins were dropped after a refused handshake.
        self._repin_pending = False

    @property
    def cache(self) -> _VerificationCache:
        return self._cache

    def _repinning(self, request: httpx.Request) -> bool:
        host, port = request.url.host, request.url.port or 443
        repinning = self._repin_pending or self._cache.knows_host(host, port)
        self._repin_pending = False
        return repinning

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
        return _spki_sha256(cert_der)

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


_INIT_ARGS_DOC = """
    Args:
        release_root_pubkey: Override the bundled release-root key. Accepts
            an ``Ed25519PublicKey``, the raw 32 bytes, or the contents of a
            key file (hex or PEM) as ``bytes`` or ``str``. ``None`` (default)
            uses the key shipped with this version of the package.
        cache: Inject a custom :class:`_VerificationCache`; mainly useful
            for tests.
        verify: ``True`` (default) or the path of a CA bundle to trust
            instead of the public CAs. An ``SSLContext`` or ``False`` is
            refused.
        ssl_context_factory: Returns a fresh ``ssl.SSLContext``; called twice.
            For TLS settings ``verify`` cannot express.
        **httpx_kwargs: Forwarded to the underlying ``httpx`` transport.
"""


class AttestedTransport(httpx.HTTPTransport, _BaseAttested):
    """Synchronous ``httpx`` transport that enforces attestation pinning.

    Example::

        from attest import AttestedTransport
        client = httpx.Client(transport=AttestedTransport())
        client.get("https://api.tresor.co/v1/models")
    """

    __doc__ = (__doc__ or "") + _INIT_ARGS_DOC

    def __init__(
        self,
        *,
        release_root_pubkey: ReleaseRootInput | None = None,
        cache: _VerificationCache | None = None,
        **httpx_kwargs: Any,
    ) -> None:
        _BaseAttested.__init__(
            self,
            release_root_pubkey=release_root_pubkey,
            cache=cache,
        )
        probe_ctx, pinned_ctx = _split_ssl_kwargs(httpx_kwargs)
        # Fetches the public attestation documents; never carries caller data.
        self._probe = httpx.HTTPTransport(verify=probe_ctx, **httpx_kwargs)
        httpx.HTTPTransport.__init__(
            self,
            verify=_pinned_ssl_context(pinned_ctx, self._cache.is_pinned),
            **httpx_kwargs,
        )

    def close(self) -> None:
        self._probe.close()
        super().close()

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _attest(self, request: httpx.Request) -> None:
        # This host's pins are about to be replaced. Request connections to it
        # were opened under the old pins and would be reused without a new
        # handshake, so drop them; the pool stays usable. A host seen for the
        # first time has no connections, and closing would only interrupt
        # responses still streaming from other hosts.
        if self._repinning(request):
            httpx.HTTPTransport.close(self)
        env_resp = self._probe.handle_request(self._attestation_request(request))
        try:
            spki_hash = self._spki_hash_from_response(env_resp)
            env_resp.read()
            envelope = self._parse_envelope(env_resp.content)
        finally:
            env_resp.close()

        bundle_resp = self._probe.handle_request(self._bundle_request(envelope))
        try:
            bundle_resp.read()
            bundle_jws = self._parse_bundle(bundle_resp.content)
        finally:
            bundle_resp.close()

        verified = self._verify_pair(envelope, bundle_jws, spki_hash)
        key = _CacheKey(host=request.url.host, port=request.url.port or 443, spki_hash=spki_hash)
        self._cache.put(key, verified)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            raise AttestationError(
                f"AttestedTransport refuses non-HTTPS scheme: {request.url.scheme}"
            )
        host = request.url.host
        port = request.url.port or 443

        if not self._cache.has_host(host, port):
            self._attest(request)
        try:
            return super().handle_request(request)
        except httpx.TransportError as exc:
            if not _pin_rejected(exc):
                raise

        # The handshake was refused before anything was sent: the host now
        # presents a key other than the verified one. Verify once more.
        self._cache.drop_host(host, port)
        self._repin_pending = True
        self._attest(request)
        try:
            return super().handle_request(request)
        except httpx.TransportError as exc:
            if _pin_rejected(exc):
                raise SPKIMismatchError(
                    f"{host}:{port} presented a TLS key other than the attested one"
                ) from exc
            raise


class AsyncAttestedTransport(httpx.AsyncHTTPTransport, _BaseAttested):
    """Asynchronous counterpart of :class:`AttestedTransport`."""

    __doc__ = (__doc__ or "") + _INIT_ARGS_DOC

    def __init__(
        self,
        *,
        release_root_pubkey: ReleaseRootInput | None = None,
        cache: _VerificationCache | None = None,
        **httpx_kwargs: Any,
    ) -> None:
        _BaseAttested.__init__(
            self,
            release_root_pubkey=release_root_pubkey,
            cache=cache,
        )
        probe_ctx, pinned_ctx = _split_ssl_kwargs(httpx_kwargs)
        self._probe = httpx.AsyncHTTPTransport(verify=probe_ctx, **httpx_kwargs)
        httpx.AsyncHTTPTransport.__init__(
            self,
            verify=_pinned_ssl_context(pinned_ctx, self._cache.is_pinned),
            **httpx_kwargs,
        )

    async def aclose(self) -> None:
        await self._probe.aclose()
        await super().aclose()

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def _attest(self, request: httpx.Request) -> None:
        # See AttestedTransport._attest.
        if self._repinning(request):
            await httpx.AsyncHTTPTransport.aclose(self)
        env_resp = await self._probe.handle_async_request(self._attestation_request(request))
        try:
            spki_hash = self._spki_hash_from_response(env_resp)
            await env_resp.aread()
            envelope = self._parse_envelope(env_resp.content)
        finally:
            await env_resp.aclose()

        bundle_resp = await self._probe.handle_async_request(self._bundle_request(envelope))
        try:
            await bundle_resp.aread()
            bundle_jws = self._parse_bundle(bundle_resp.content)
        finally:
            await bundle_resp.aclose()

        verified = self._verify_pair(envelope, bundle_jws, spki_hash)
        key = _CacheKey(host=request.url.host, port=request.url.port or 443, spki_hash=spki_hash)
        self._cache.put(key, verified)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "https":
            raise AttestationError(
                f"AsyncAttestedTransport refuses non-HTTPS scheme: {request.url.scheme}"
            )
        host = request.url.host
        port = request.url.port or 443

        if not self._cache.has_host(host, port):
            await self._attest(request)
        try:
            return await super().handle_async_request(request)
        except httpx.TransportError as exc:
            if not _pin_rejected(exc):
                raise

        self._cache.drop_host(host, port)
        self._repin_pending = True
        await self._attest(request)
        try:
            return await super().handle_async_request(request)
        except httpx.TransportError as exc:
            if _pin_rejected(exc):
                raise SPKIMismatchError(
                    f"{host}:{port} presented a TLS key other than the attested one"
                ) from exc
            raise


__all__ = ["AsyncAttestedTransport", "AttestedTransport"]
