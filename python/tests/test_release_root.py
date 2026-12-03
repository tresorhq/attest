from __future__ import annotations

import pytest

from attest import load_bundled_release_root, load_release_root, parse_release_root


def test_parse_release_root_skips_comments() -> None:
    text = """# comment line
    # another comment
    11223344556677889900112233445566778899001122334455667788990011aa
    # trailing comment
    """
    pub = parse_release_root(text)
    assert pub.public_bytes_raw().hex() == (
        "11223344556677889900112233445566778899001122334455667788990011aa"
    )


def test_parse_release_root_rejects_non_hex() -> None:
    with pytest.raises(ValueError):
        parse_release_root("not-hex-at-all")


def test_parse_release_root_rejects_short_key() -> None:
    with pytest.raises(ValueError):
        parse_release_root("aabb")


def test_load_bundled_release_root_returns_ed25519() -> None:
    pub = load_bundled_release_root()
    # Bundled placeholder is 32 zero bytes — confirm we got an
    # Ed25519 public key of the right length.
    assert len(pub.public_bytes_raw()) == 32


def test_load_release_root_accepts_every_documented_form() -> None:
    from cryptography.hazmat.primitives import serialization

    key = load_bundled_release_root()
    raw = key.public_bytes_raw()
    pem = key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    # What Path("release-root.pub").read_bytes() returns for a hex file.
    hex_file = raw.hex().encode() + b"\n"
    for form in (key, raw, hex_file, hex_file.decode(), pem, pem.decode()):
        assert load_release_root(form).public_bytes_raw() == raw
    assert load_release_root(None).public_bytes_raw() == raw


def test_load_release_root_rejects_a_non_ed25519_pem() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    pem = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with pytest.raises(ValueError, match="Ed25519"):
        load_release_root(pem)
