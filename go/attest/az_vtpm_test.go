package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The conformance envelope quotes PCRs 0..2. Each case re-signs its bundle
// with a PCR policy that must not approve that quote.
func TestVerifyAzVTPM_RejectsUnapprovedPCRs(t *testing.T) {
	dir := filepath.Join("..", "..", "conformance", "fixtures", "v1.az-snp-vtpm")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			// The fixtures live outside the Go module.
			t.Skipf("v1.az-snp-vtpm conformance fixture missing (%s)", name)
		}
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return b
	}
	var env EnvelopeAzVTPM
	if err := json.Unmarshal(read("envelope.json"), &env); err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	var expected struct {
		Now string `json:"now"`
	}
	if err := json.Unmarshal(read("expected.json"), &expected); err != nil {
		t.Fatalf("parse expected: %v", err)
	}
	now, err := time.Parse(time.RFC3339, expected.Now)
	if err != nil {
		t.Fatalf("parse now: %v", err)
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(strings.Split(strings.TrimSpace(string(read("bundle.jws"))), ".")[1])
	if err != nil {
		t.Fatalf("decode bundle payload: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	cases := map[string]func(policy map[string][]string){
		"no policy":             func(p map[string][]string) { clear(p) },
		"value not approved":    func(p map[string][]string) { p["2"] = []string{strings.Repeat("ff", 32)} },
		"quoted PCR unpinned":   func(p map[string][]string) { delete(p, "2") },
		"pinned PCR not quoted": func(p map[string][]string) { p["7"] = []string{strings.Repeat("07", 32)} },
		"malformed value":       func(p map[string][]string) { p["2"] = append(p["2"], "not-a-hash") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			var bundle TrustBundle
			if err := json.Unmarshal(payloadJSON, &bundle); err != nil {
				t.Fatalf("parse bundle payload: %v", err)
			}
			mutate(bundle.AllowedVTPMPCRs)
			_, err := VerifyAzVTPM(InputsAzVTPM{
				Envelope:          env,
				BundleJWS:         signRawJWS(t, priv, `{"alg":"EdDSA","typ":"JWT"}`, bundle, false),
				ReleaseRootPubKey: pub,
				LiveTLSSPKI:       read("live_tls_spki.bin"),
				Now:               now,
			})
			if !errors.Is(err, ErrTPMQuotePCRPolicyMismatch) {
				t.Fatalf("got %v, want ErrTPMQuotePCRPolicyMismatch", err)
			}
		})
	}
}
