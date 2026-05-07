package attest

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"
)

// bundledReleaseRoot is the pinned release-root public key shipped with this
// SDK build. The file contains a single 32-byte raw Ed25519 public key as
// hex (lines starting with "#" are comments). Mirrors the Python and
// TypeScript SDKs' bundled-key convention.
//
//go:embed data/release-root.pub
var bundledReleaseRoot []byte

// LoadBundledReleaseRoot returns the Ed25519 public key bundled with this
// SDK build. Callers that pin to the SDK release stream can pass the result
// straight into Inputs.ReleaseRootPubKey instead of plumbing a key through
// configuration.
func LoadBundledReleaseRoot() (ed25519.PublicKey, error) {
	return ParseReleaseRoot(bundledReleaseRoot)
}

// ParseReleaseRoot parses a release-root pubkey file: a 32-byte raw Ed25519
// key encoded as hex on a single non-comment, non-blank line. Lines
// beginning with "#" or "=" are ignored.
func ParseReleaseRoot(data []byte) (ed25519.PublicKey, error) {
	var hexLine string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "=") {
			continue
		}
		hexLine = line
		break
	}
	if hexLine == "" {
		return nil, fmt.Errorf("release-root file contains no hex line")
	}
	raw, err := hex.DecodeString(hexLine)
	if err != nil {
		return nil, fmt.Errorf("release-root key is not valid hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("release-root key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}
