"""Shared JWS protected-header parsing for trust bundle and manifest.

Both the trust bundle JWS (``_bundle.py``) and the workload-identity
manifest JWS (``_manifest.py``) sign data the same way: EdDSA over the
standard JWS signing input (``header_b64 + "." + payload_b64`` as
ASCII).

Tresor extends the standard JWS protected header with one optional
parameter, ``tresor_sigtransform``, used by YubiKey-PIV-signed bundles
to work around the device's ~2019-byte hardware input cap. When set,
the parameter MUST also appear in ``crit`` (RFC 7515 §4.1.11) so
verifiers that don't understand it reject the JWS instead of accepting
a forged signature.

Currently the only defined transform is ``"sha256"``: signing input is
``SHA-256(header_b64 + "." + payload_b64)``, 32 bytes.
"""

from __future__ import annotations

import base64
import hashlib
import json

JWS_SIG_TRANSFORM_SHA256 = "sha256"

# Whitelist of `crit` names this verifier understands. RFC 7515 §4.1.11
# requires that any name in `crit` not understood by the verifier MUST
# cause the JWS to be rejected.
_KNOWN_CRIT_PARAMS: frozenset[str] = frozenset({"tresor_sigtransform"})


def parse_jws_signing_input(
    header_b64: str,
    payload_b64: str,
    malformed_exc: type[Exception],
) -> bytes:
    """Validate the JWS protected header and return the bytes the signer signed.

    Args:
        header_b64: First segment of the compact JWS (base64url).
        payload_b64: Second segment.
        malformed_exc: Exception class to raise on any header / crit /
            sigtransform validation failure. Callers pass a domain-
            specific class (``BundleMalformedError`` for trust bundles,
            ``WorkloadManifestMalformedError`` for manifests) so the
            user-facing error type stays meaningful.

    Returns:
        Bytes that the signer's Ed25519 key actually signed. Standard
        JWS: ``header_b64 + "." + payload_b64`` ASCII. With
        ``tresor_sigtransform: "sha256"``: 32-byte SHA-256 digest of
        that string.
    """
    pad = "=" * (-len(header_b64) % 4)
    try:
        header_json = base64.urlsafe_b64decode(header_b64 + pad)
    except (ValueError, TypeError) as exc:
        raise malformed_exc(f"JWS header base64: {exc}") from exc
    try:
        header = json.loads(header_json)
    except json.JSONDecodeError as exc:
        raise malformed_exc(f"JWS header is not JSON: {exc}") from exc
    if not isinstance(header, dict):
        raise malformed_exc("JWS header is not a JSON object")
    if header.get("alg") != "EdDSA":
        raise malformed_exc(f"unsupported JWS alg: {header.get('alg')!r}")

    crit = header.get("crit")
    if crit is not None:
        if not isinstance(crit, list) or not all(isinstance(c, str) for c in crit):
            raise malformed_exc("JWS `crit` must be an array of strings")
        for name in crit:
            # RFC 7515 §4.1.11: every name in `crit` must (a) be
            # understood by the verifier and (b) appear as a key in the
            # protected header.
            if name not in _KNOWN_CRIT_PARAMS:
                raise malformed_exc(f"unknown JWS crit parameter: {name!r}")
            if name not in header:
                raise malformed_exc(
                    f"JWS crit names {name!r} but header has no such field"
                )

    raw_signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    transform = header.get("tresor_sigtransform")
    if transform is None:
        return raw_signing_input

    # If the producer set tresor_sigtransform, it MUST also list it in
    # crit — otherwise a stripped-crit attacker could downgrade us.
    if not crit or "tresor_sigtransform" not in crit:
        raise malformed_exc(
            "tresor_sigtransform set but not listed in JWS `crit`"
        )
    if transform == JWS_SIG_TRANSFORM_SHA256:
        return hashlib.sha256(raw_signing_input).digest()
    raise malformed_exc(f"unsupported tresor_sigtransform: {transform!r}")
