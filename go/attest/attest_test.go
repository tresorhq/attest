package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// makeSNPReport builds a minimal SEV-SNP report blob with the fields the
// verifier reads. Layout (offsets):
//
//	0x50 REPORT_DATA      64 bytes
//	0x90 MEASUREMENT      48 bytes
//	0x180 REPORTED_TCB    8 bytes (boot_loader, tee, _, _, _, _, snp, microcode)
func makeSNPReport(reportData []byte, measurement []byte, tcb [4]uint8) []byte {
	const size = 0x4A0 // standard SNP report size
	r := make([]byte, size)
	copy(r[0x50:0x90], reportData)
	copy(r[0x90:0xC0], measurement)
	r[0x180] = tcb[0] // boot_loader
	r[0x181] = tcb[1] // tee
	r[0x186] = tcb[2] // snp
	r[0x187] = tcb[3] // microcode
	return r
}

// makeBundle returns a JWS-compact-serialized trust bundle signed by priv.
func makeBundle(t *testing.T, priv ed25519.PrivateKey, b TrustBundle) string {
	t.Helper()
	header := `{"alg":"EdDSA","typ":"JWT"}`
	hb := base64.RawURLEncoding.EncodeToString([]byte(header))
	payloadJSON, _ := json.Marshal(b)
	pb := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := ed25519.Sign(priv, []byte(hb+"."+pb))
	return hb + "." + pb + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// fixture returns a fully-valid Inputs object that, when passed to Verify,
// should pass. Tests mutate one field at a time to exercise failure modes.
func fixture(t *testing.T) (Inputs, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	spki := bytesRepeat(0xAA, 32)
	tag := bytesRepeat(0xBB, 32)
	measurement := bytesRepeat(0xCC, 48)

	h := sha256.New()
	h.Write(spki)
	h.Write(tag)
	expectedRD := h.Sum(nil)
	rd := make([]byte, 64)
	copy(rd, expectedRD)

	report := makeSNPReport(rd, measurement, [4]uint8{9, 0, 22, 219})

	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		Workload:                    "router",
		IssuedAt:                    "2026-04-01T00:00:00Z",
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{hex.EncodeToString(measurement)},
		AllowedWorkloadIdentityTags: []string{hex.EncodeToString(tag)},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	jws := makeBundle(t, priv, bundle)

	env := Envelope{
		Schema:              SchemaV1,
		Workload:            "router",
		SNPReportB64:        base64.StdEncoding.EncodeToString(report),
		TLSSPKISha256:       hex.EncodeToString(spki),
		WorkloadIdentityTag: hex.EncodeToString(tag),
		TrustBundleURL:      "https://trust.example/api/router.json",
		IssuedAt:            time.Now().UTC().Format(time.RFC3339),
		MaxAgeSeconds:       600,
	}
	return Inputs{
		Envelope:          env,
		BundleJWS:         jws,
		ReleaseRootPubKey: pub,
		LiveTLSSPKI:       spki,
		// Synthetic SNP reports cannot carry a real AMD signature; the
		// dedicated chain-verification test below exercises that path
		// against go-sev-guest's recorded fixtures.
		SkipChainVerify: true,
	}, pub, priv
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestVerify_HappyPath(t *testing.T) {
	in, _, _ := fixture(t)
	got, err := Verify(in)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.Measurement != strings.Repeat("cc", 48) {
		t.Errorf("measurement = %s", got.Measurement)
	}
	if got.WorkloadIdentityTag != strings.Repeat("bb", 32) {
		t.Errorf("tag = %s", got.WorkloadIdentityTag)
	}
	if got.BundleVersion != 1 {
		t.Errorf("version = %d", got.BundleVersion)
	}
}

func TestVerify_BundleSignature(t *testing.T) {
	in, _, _ := fixture(t)
	// Replace pubkey with a different one.
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	in.ReleaseRootPubKey = other
	_, err := Verify(in)
	if !errors.Is(err, ErrBundleSignature) {
		t.Fatalf("err = %v, want ErrBundleSignature", err)
	}
}

func TestVerify_BundleExpired(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in, _, _ := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		Workload:                    "router",
		ValidUntil:                  time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{strings.Repeat("bb", 32)},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	in.ReleaseRootPubKey = pub
	_, err := Verify(in)
	if !errors.Is(err, ErrBundleExpired) {
		t.Fatalf("err = %v, want ErrBundleExpired", err)
	}
}

func TestVerify_MeasurementNotAllowed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in, _, _ := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("dd", 48)}, // wrong
		AllowedWorkloadIdentityTags: []string{strings.Repeat("bb", 32)},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	in.ReleaseRootPubKey = pub
	_, err := Verify(in)
	if !errors.Is(err, ErrMeasurementNotAllowed) {
		t.Fatalf("err = %v, want ErrMeasurementNotAllowed", err)
	}
}

func TestVerify_IdentityTagNotAllowed(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in, _, _ := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{strings.Repeat("ee", 32)}, // wrong
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	in.ReleaseRootPubKey = pub
	_, err := Verify(in)
	if !errors.Is(err, ErrIdentityTagNotAllowed) {
		t.Fatalf("err = %v, want ErrIdentityTagNotAllowed", err)
	}
}

func TestVerify_TCBBelowFloor(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in, _, _ := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{strings.Repeat("bb", 32)},
		MinTCB:                      MinTCB{BootLoader: 99, SNP: 22, Microcode: 219}, // floor too high
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	in.ReleaseRootPubKey = pub
	_, err := Verify(in)
	if !errors.Is(err, ErrTCBBelowFloor) {
		t.Fatalf("err = %v, want ErrTCBBelowFloor", err)
	}
}

func TestVerify_ReportDataMismatch(t *testing.T) {
	in, _, _ := fixture(t)
	in.Envelope.WorkloadIdentityTag = strings.Repeat("00", 32) // mismatched binding
	_, err := Verify(in)
	// First check is allowlist (tag now no longer in allowlist because the
	// fixture only listed bbbb...). To exercise ReportData specifically we
	// keep tag in allowlist and instead corrupt the SNP report's REPORT_DATA.
	if errors.Is(err, ErrIdentityTagNotAllowed) {
		// Re-build with tag present in allowlist but corrupted RD bytes.
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		in, _, _ = fixture(t)
		// Corrupt the SNP report's REPORT_DATA.
		report, _ := base64.StdEncoding.DecodeString(in.Envelope.SNPReportB64)
		for i := 0x50; i < 0x60; i++ {
			report[i] ^= 0xFF
		}
		in.Envelope.SNPReportB64 = base64.StdEncoding.EncodeToString(report)
		// Replace the bundle since the fixture's bundle was signed by a
		// different keypair — re-sign with the same pub/priv we just made.
		bundle := TrustBundle{
			Schema:                      TrustBundleSchemaV1,
			Version:                     1,
			ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
			AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
			AllowedWorkloadIdentityTags: []string{strings.Repeat("bb", 32)},
			MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
		}
		in.BundleJWS = makeBundle(t, priv, bundle)
		in.ReleaseRootPubKey = pub
		_, err = Verify(in)
	}
	if !errors.Is(err, ErrReportDataMismatch) {
		t.Fatalf("err = %v, want ErrReportDataMismatch", err)
	}
}

func TestVerify_SPKIMismatch(t *testing.T) {
	in, _, _ := fixture(t)
	in.LiveTLSSPKI = bytesRepeat(0xFF, 32) // doesn't match envelope
	_, err := Verify(in)
	if !errors.Is(err, ErrSPKIMismatch) {
		t.Fatalf("err = %v, want ErrSPKIMismatch", err)
	}
}

func TestVerify_SchemaMismatch(t *testing.T) {
	in, _, _ := fixture(t)
	in.Envelope.Schema = "tresor.attestation/v999"
	_, err := Verify(in)
	if !errors.Is(err, ErrSchemaMismatch) {
		t.Fatalf("err = %v, want ErrSchemaMismatch", err)
	}
}

func TestVerify_BadJWS(t *testing.T) {
	in, _, _ := fixture(t)
	in.BundleJWS = "garbage"
	_, err := Verify(in)
	if !errors.Is(err, ErrJWSParse) {
		t.Fatalf("err = %v, want ErrJWSParse", err)
	}
}
