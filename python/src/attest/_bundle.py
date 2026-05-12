"""Trust-bundle JWS verification.

The trust bundle is delivered as a JWS compact serialization
(``header.payload.signature``) signed with EdDSA/Ed25519 by the release
root key. We do not pull in a full JOSE library: signature verification
is one ``Ed25519PublicKey.verify`` call, and the structure is trivial.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._envelope import TrustBundle
from ._errors import (
    BundleExpiredError,
    BundleMalformedError,
    BundleSignatureError,
)
from ._jws import parse_jws_signing_input


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s + pad)
    except (ValueError, TypeError) as exc:
        raise BundleMalformedError(f"invalid base64url segment: {exc}") from exc


def verify_bundle(
    jws: str,
    release_root_pubkey: Ed25519PublicKey,
    *,
    now: datetime | None = None,
) -> TrustBundle:
    """Verify the JWS, parse the payload, and check freshness.

    Args:
        jws: Compact-serialised JWS string ``header.payload.sig``.
        release_root_pubkey: Pinned Ed25519 public key.
        now: Reference time for expiry check (defaults to ``datetime.now(UTC)``).

    Returns:
        Parsed and validated :class:`TrustBundle`.

    Raises:
        BundleMalformedError: JWS is not three dot-separated segments,
            header is not JSON, alg is not ``EdDSA``, or payload is not
            valid JSON.
        BundleSignatureError: signature does not verify.
        BundleExpiredError: ``valid_until`` is in the past or
            ``issued_at`` is in the future (with 60s skew tolerance).
        SchemaMismatchError: payload schema is not ``tresor.trust-bundle/v1``.
    """
    parts = jws.strip().split(".")
    if len(parts) != 3:
        raise BundleMalformedError(
            f"JWS compact form expects 3 segments, got {len(parts)}"
        )
    header_b64, payload_b64, sig_b64 = parts

    signing_input = parse_jws_signing_input(
        header_b64, payload_b64, BundleMalformedError
    )
    signature = _b64url_decode(sig_b64)

    try:
        release_root_pubkey.verify(signature, signing_input)
    except InvalidSignature as exc:
        raise BundleSignatureError("trust bundle JWS signature did not verify") from exc

    try:
        payload_obj = json.loads(_b64url_decode(payload_b64))
    except json.JSONDecodeError as exc:
        raise BundleMalformedError(f"JWS payload is not JSON: {exc}") from exc
    if not isinstance(payload_obj, dict):
        raise BundleMalformedError("JWS payload is not a JSON object")
    payload: dict[str, Any] = payload_obj

    bundle = TrustBundle.from_dict(payload)

    reference = now if now is not None else datetime.now(timezone.utc)
    # 60s skew tolerance, mirroring the Go reference verifier.
    skew_seconds = 60
    if (bundle.valid_until - reference).total_seconds() < -skew_seconds:
        raise BundleExpiredError(
            f"trust bundle expired at {bundle.valid_until.isoformat()} "
            f"(now {reference.isoformat()})"
        )
    if (bundle.issued_at - reference).total_seconds() > skew_seconds:
        raise BundleExpiredError(
            f"trust bundle issued in the future at {bundle.issued_at.isoformat()} "
            f"(now {reference.isoformat()})"
        )
    return bundle


def sign_bundle(
    payload: dict[str, Any],
    private_key: Any,
    *,
    sig_transform: str | None = None,
) -> str:
    """Test helper: produce a JWS compact serialisation of ``payload``.

    Used by the test suite to build synthetic bundles. ``private_key``
    is a ``cryptography`` Ed25519PrivateKey.

    If ``sig_transform == "sha256"``, the protected header carries the
    ``tresor_sigtransform`` extension (and ``crit``) and the bytes
    actually signed are SHA-256 of the standard JWS signing input.
    This mirrors what the YubiKey-PIV signer in tresor-platform
    produces for prod bundles.
    """
    header: dict[str, Any] = {"alg": "EdDSA", "typ": "JWT"}
    if sig_transform == "sha256":
        header["crit"] = ["tresor_sigtransform"]
        header["tresor_sigtransform"] = "sha256"
    elif sig_transform is not None:
        raise ValueError(f"unsupported sig_transform: {sig_transform!r}")
    header_b64 = (
        base64.urlsafe_b64encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        .rstrip(b"=")
        .decode("ascii")
    )
    payload_b64 = (
        base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        .rstrip(b"=")
        .decode("ascii")
    )
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    to_sign = (
        hashlib.sha256(signing_input).digest()
        if sig_transform == "sha256"
        else signing_input
    )
    signature = private_key.sign(to_sign)
    sig_b64 = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return f"{header_b64}.{payload_b64}.{sig_b64}"


__all__ = ["sign_bundle", "verify_bundle"]
