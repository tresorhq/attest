"""Bundled-resource access for the pinned release root public key."""

from __future__ import annotations

from importlib import resources

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

# What callers may pass as a release-root key: a key object, the raw 32 bytes,
# or the contents of a key file (hex or PEM).
ReleaseRootInput = Ed25519PublicKey | bytes | str


def load_bundled_release_root() -> Ed25519PublicKey:
    """Return the Ed25519 public key bundled with this distribution.

    The pubkey lives in ``attest/data/release-root.pub`` as raw
    32-byte hex (non-comment lines, ``#``-prefixed lines ignored).
    """
    with resources.as_file(
        resources.files("attest").joinpath("data/release-root.pub")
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


def load_release_root(value: ReleaseRootInput | None) -> Ed25519PublicKey:
    """Return ``value`` as a key object; ``None`` means the bundled key."""
    if value is None:
        return load_bundled_release_root()
    if isinstance(value, Ed25519PublicKey):
        return value
    if isinstance(value, bytes):
        if len(value) == 32:
            return Ed25519PublicKey.from_public_bytes(value)
        try:
            value = value.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("release-root key must be 32 raw bytes, hex or PEM") from exc
    if not isinstance(value, str):
        raise TypeError(f"unsupported release-root key type: {type(value).__name__}")
    if "-----BEGIN" in value:
        key = load_pem_public_key(value.encode("ascii"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("release-root PEM is not an Ed25519 public key")
        return key
    return parse_release_root(value)


__all__ = [
    "ReleaseRootInput",
    "load_bundled_release_root",
    "load_release_root",
    "parse_release_root",
]
