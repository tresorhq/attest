"""Bundled-resource access for the pinned release root public key."""

from __future__ import annotations

from importlib import resources

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def load_bundled_release_root() -> Ed25519PublicKey:
    """Return the Ed25519 public key bundled with this distribution.

    The pubkey lives in ``tresor_attest/data/release-root.pub`` as raw
    32-byte hex (non-comment lines, ``#``-prefixed lines ignored).
    """
    with resources.as_file(
        resources.files("tresor_attest").joinpath("data/release-root.pub")
    ) as path:
        text = path.read_text(encoding="utf-8")
    return parse_release_root(text)


def parse_release_root(text: str) -> Ed25519PublicKey:
    """Parse a release-root pubkey file (hex on a single non-comment line)."""
    hex_value: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("="):
            continue
        hex_value = line
        break
    if hex_value is None:
        raise ValueError("release-root file contains no hex line")
    try:
        raw = bytes.fromhex(hex_value)
    except ValueError as exc:
        raise ValueError(f"release-root key is not valid hex: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"release-root key must be 32 bytes, got {len(raw)}")
    return Ed25519PublicKey.from_public_bytes(raw)


__all__ = ["load_bundled_release_root", "parse_release_root"]
