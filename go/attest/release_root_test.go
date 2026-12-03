package attest

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"
)

func TestLoadBundledReleaseRoot(t *testing.T) {
	pub, err := LoadBundledReleaseRoot()
	if err != nil {
		t.Fatalf("LoadBundledReleaseRoot: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("bundled key wrong size: got %d want %d", len(pub), ed25519.PublicKeySize)
	}
}

func TestParseReleaseRootSkipsComments(t *testing.T) {
	text := "# header comment\n" +
		"\n" +
		"68be105ce93cb517609a6d1b4d96897a51489c3609cdc02b396292fc5e17d9cc\n"
	pub, err := ParseReleaseRoot([]byte(text))
	if err != nil {
		t.Fatalf("ParseReleaseRoot: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("parsed key wrong size: got %d", len(pub))
	}
}

func TestParseReleaseRootRejectsNonHex(t *testing.T) {
	if _, err := ParseReleaseRoot([]byte("not-hex-at-all")); err == nil {
		t.Fatal("expected error for non-hex input")
	}
}

func TestParseReleaseRootRejectsShortKey(t *testing.T) {
	_, err := ParseReleaseRoot([]byte("aabb"))
	if err == nil {
		t.Fatal("expected error for short key")
	}
	if !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseReleaseRootRejectsEmpty(t *testing.T) {
	if _, err := ParseReleaseRoot([]byte("# only a comment\n")); err == nil {
		t.Fatal("expected error for empty key file")
	}
}

func TestParseReleaseRootAcceptsRawAndPEM(t *testing.T) {
	want, err := LoadBundledReleaseRoot()
	if err != nil {
		t.Fatalf("LoadBundledReleaseRoot: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(want)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	forms := map[string][]byte{
		"raw": want,
		"pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
	}
	for name, data := range forms {
		got, err := ParseReleaseRoot(data)
		if err != nil || !got.Equal(want) {
			t.Errorf("%s: got %x, err %v", name, got, err)
		}
	}
}
