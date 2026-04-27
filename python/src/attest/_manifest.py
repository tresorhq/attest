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

from ._envelope import WORKLOAD_MANIFEST_SCHEMA_V1, WorkloadManifest
from ._errors import (
    SchemaMismatchError,
    WorkloadManifestMalformedError,
    WorkloadManifestMismatchError,
    WorkloadManifestSignatureInvalidError,
    WorkloadManifestTagMismatchError,
)


def verify_workload_manifest(
    jws: str,
    tag_hex: str,
    envelope_workload: str,
    release_root_pubkey: Ed25519PublicKey,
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

    try:
        header = json.loads(_b64url_decode(header_b64))
    except (ValueError, json.JSONDecodeError) as exc:
        raise WorkloadManifestMalformedError(f"JWS header: {exc}") from exc
    if not isinstance(header, dict) or header.get("alg") != "EdDSA":
        raise WorkloadManifestMalformedError(
            f"unsupported JWS alg: {header.get('alg') if isinstance(header, dict) else header!r}"
        )

    try:
        signature = _b64url_decode(sig_b64)
    except ValueError as exc:
        raise WorkloadManifestMalformedError(f"JWS signature base64: {exc}") from exc

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        release_root_pubkey.verify(signature, signing_input)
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


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


__all__ = ["verify_workload_manifest"]
