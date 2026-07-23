"""Workload-identity manifest JWS verification (spec §5.1 / §6).

Mirrors the Go reference verifier's ``verifyWorkloadIdentityManifest``.
The JWS uses EdDSA / Ed25519, the same algorithm as the trust bundle,
but signature failure raises a distinct exception class so callers can
distinguish "the trust bundle is forged" from "this binary's identity
is forged".
"""

from __future__ import annotations

import base64
import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._envelope import (
    TRUST_BUNDLE_SCHEMA_V1,
    WORKLOAD_MANIFEST_SCHEMA_V1,
    TrustBundle,
    WorkloadManifest,
)
from ._errors import (
    SchemaMismatchError,
    WorkloadManifestMalformedError,
    WorkloadManifestMismatchError,
    WorkloadManifestSignatureInvalidError,
    WorkloadManifestTagMismatchError,
)
from ._jws import parse_jws_signing_input


def verify_workload_manifest(
    jws: str,
    tag_hex: str,
    envelope_workload: str,
    manifest_pubkey: Ed25519PublicKey,
) -> WorkloadManifest:
    """Run spec §6 steps 7 / 7a / 7b on the workload-identity JWS.

    Returns the verified manifest payload, or raises one of the
    ``WorkloadManifest*Error`` classes.
    """
    parts = jws.strip().split(".")
    if len(parts) != 3:
        raise WorkloadManifestMalformedError(
            f"JWS compact form expects 3 segments, got {len(parts)}"
        )
    header_b64, payload_b64, sig_b64 = parts

    signing_input = parse_jws_signing_input(
        header_b64, payload_b64, WorkloadManifestMalformedError
    )

    try:
        signature = _b64url_decode(sig_b64)
    except ValueError as exc:
        raise WorkloadManifestMalformedError(f"JWS signature base64: {exc}") from exc

    try:
        manifest_pubkey.verify(signature, signing_input)
    except InvalidSignature as exc:
        raise WorkloadManifestSignatureInvalidError(
            "workload-identity manifest JWS signature did not verify"
        ) from exc

    # Step 7a: SHA-256(jws bytes) must equal the envelope's tag.
    got_tag = hashlib.sha256(jws.encode("ascii")).digest()
    try:
        want_tag = bytes.fromhex(tag_hex)
    except ValueError as exc:
        raise WorkloadManifestTagMismatchError(f"tag hex: {exc}") from exc
    if got_tag != want_tag:
        raise WorkloadManifestTagMismatchError(
            f"sha256(jws)={got_tag.hex()} tag={want_tag.hex()}"
        )

    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except (ValueError, json.JSONDecodeError) as exc:
        raise WorkloadManifestMalformedError(f"JWS payload: {exc}") from exc
    if not isinstance(payload, dict):
        raise WorkloadManifestMalformedError("JWS payload is not a JSON object")

    manifest = WorkloadManifest.from_dict(payload)
    if manifest.schema != WORKLOAD_MANIFEST_SCHEMA_V1:
        raise SchemaMismatchError(
            f"workload manifest schema {manifest.schema!r} != {WORKLOAD_MANIFEST_SCHEMA_V1!r}"
        )

    # Step 7b: workload field must match envelope's workload claim.
    if manifest.workload != envelope_workload:
        raise WorkloadManifestMismatchError(
            f"manifest workload={manifest.workload!r} envelope workload={envelope_workload!r}"
        )
    return manifest


def resolve_manifest_pubkey(
    bundle: TrustBundle,
    release_root_pubkey: Ed25519PublicKey,
) -> Ed25519PublicKey:
    if bundle.schema != TRUST_BUNDLE_SCHEMA_V1:
        raise SchemaMismatchError(
            f"trust bundle schema {bundle.schema!r} != {TRUST_BUNDLE_SCHEMA_V1!r}"
        )

    if (
        bundle.delegated_keys is None
        or bundle.delegated_keys.workload_manifest is None
    ):
        return release_root_pubkey

    delegated_key = bundle.delegated_keys.workload_manifest
    if delegated_key.alg and delegated_key.alg != "EdDSA":
        raise WorkloadManifestMalformedError(
            f"delegated workload_manifest alg={delegated_key.alg!r} (only EdDSA supported)"
        )
    try:
        raw_pubkey = bytes.fromhex(delegated_key.raw_pubkey_hex)
    except ValueError as exc:
        raise WorkloadManifestMalformedError(
            f"delegated workload_manifest raw_pubkey_hex: {exc}"
        ) from exc
    if len(raw_pubkey) != 32:
        raise WorkloadManifestMalformedError(
            f"delegated workload_manifest raw_pubkey_hex wrong size: {len(raw_pubkey)}"
        )
    return Ed25519PublicKey.from_public_bytes(raw_pubkey)


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


__all__ = ["resolve_manifest_pubkey", "verify_workload_manifest"]
