from __future__ import annotations

import pytest

from tresor_attest import load_bundled_release_root, parse_release_root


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
