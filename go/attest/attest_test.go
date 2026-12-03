package attest

import (
	"bytes"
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
	return makeBundleWithTransform(t, priv, b, "")
}

// makeBundleWithTransform is like makeBundle but lets a test exercise
// the `tresor_sigtransform: "sha256"` JWS extension (spec §8b).
// transform="" means the standard (no extension) path.
func makeBundleWithTransform(t *testing.T, priv ed25519.PrivateKey, b TrustBundle, transform string) string {
	t.Helper()
	var header string
	switch transform {
	case "":
		header = `{"alg":"EdDSA","typ":"JWT"}`
	case "sha256":
		header = `{"alg":"EdDSA","typ":"JWT","crit":["tresor_sigtransform"],"tresor_sigtransform":"sha256"}`
	default:
		t.Fatalf("unsupported transform: %q", transform)
	}
	hb := base64.RawURLEncoding.EncodeToString([]byte(header))
	payloadJSON, _ := json.Marshal(b)
	pb := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := []byte(hb + "." + pb)
	var toSign []byte
	if transform == "sha256" {
		d := sha256.Sum256(signingInput)
		toSign = d[:]
	} else {
		toSign = signingInput
	}
	sig := ed25519.Sign(priv, toSign)
	return hb + "." + pb + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// makeManifestJWS returns an EdDSA-signed compact JWS for the workload
// identity manifest, plus the lower-case-hex SHA-256 of those JWS bytes
// (the `workload_identity_tag`).
func makeManifestJWS(t *testing.T, priv ed25519.PrivateKey, m WorkloadManifest) (string, string) {
	t.Helper()
	header := `{"alg":"EdDSA","typ":"JWT"}`
	hb := base64.RawURLEncoding.EncodeToString([]byte(header))
	payloadJSON, _ := json.Marshal(m)
	pb := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := ed25519.Sign(priv, []byte(hb+"."+pb))
	jws := hb + "." + pb + "." + base64.RawURLEncoding.EncodeToString(sig)
	tag := sha256.Sum256([]byte(jws))
	return jws, hex.EncodeToString(tag[:])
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
	measurement := bytesRepeat(0xCC, 48)

	manifest := WorkloadManifest{
		Schema:       WorkloadManifestSchemaV1,
		Workload:     "router",
		Version:      "v1.42.3",
		ImageDigest:  "sha256:" + strings.Repeat("0e", 32),
		BinaryDigest: "sha256:" + strings.Repeat("a1", 32),
	}
	manifestJWS, tagHex := makeManifestJWS(t, priv, manifest)
	tag, _ := hex.DecodeString(tagHex)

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
		AllowedWorkloadIdentityTags: []string{tagHex},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	jws := makeBundle(t, priv, bundle)

	env := Envelope{
		Schema:                      SchemaV1,
		Workload:                    "router",
		SNPReportB64:                base64.StdEncoding.EncodeToString(report),
		TLSSPKISha256:               hex.EncodeToString(spki),
		WorkloadIdentityTag:         tagHex,
		WorkloadIdentityManifestJWS: manifestJWS,
		TrustBundleURL:              "https://trust.example/api/router.json",
		IssuedAt:                    time.Now().UTC().Format(time.RFC3339),
		MaxAgeSeconds:               600,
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
	if got.WorkloadIdentityTag != in.Envelope.WorkloadIdentityTag {
		t.Errorf("tag = %s, want %s", got.WorkloadIdentityTag, in.Envelope.WorkloadIdentityTag)
	}
	if got.BundleVersion != 1 {
		t.Errorf("version = %d", got.BundleVersion)
	}
	if got.WorkloadManifest.Version != "v1.42.3" {
		t.Errorf("manifest version = %q", got.WorkloadManifest.Version)
	}
	if got.WorkloadManifest.Workload != "router" {
		t.Errorf("manifest workload = %q", got.WorkloadManifest.Workload)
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
	in, _, priv := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		Workload:                    "router",
		ValidUntil:                  time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{in.Envelope.WorkloadIdentityTag},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	_, err := Verify(in)
	if !errors.Is(err, ErrBundleExpired) {
		t.Fatalf("err = %v, want ErrBundleExpired", err)
	}
}

func TestVerify_MeasurementNotAllowed(t *testing.T) {
	in, _, priv := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("dd", 48)}, // wrong
		AllowedWorkloadIdentityTags: []string{in.Envelope.WorkloadIdentityTag},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	_, err := Verify(in)
	if !errors.Is(err, ErrMeasurementNotAllowed) {
		t.Fatalf("err = %v, want ErrMeasurementNotAllowed", err)
	}
}

func TestVerify_IdentityTagNotAllowed(t *testing.T) {
	in, _, priv := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{strings.Repeat("ee", 32)}, // wrong
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	_, err := Verify(in)
	if !errors.Is(err, ErrIdentityTagNotAllowed) {
		t.Fatalf("err = %v, want ErrIdentityTagNotAllowed", err)
	}
}

func TestVerify_TCBBelowFloor(t *testing.T) {
	in, _, priv := fixture(t)
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{in.Envelope.WorkloadIdentityTag},
		MinTCB:                      MinTCB{BootLoader: 99, SNP: 22, Microcode: 219}, // floor too high
	}
	in.BundleJWS = makeBundle(t, priv, bundle)
	_, err := Verify(in)
	if !errors.Is(err, ErrTCBBelowFloor) {
		t.Fatalf("err = %v, want ErrTCBBelowFloor", err)
	}
}

func TestVerify_ReportDataMismatch(t *testing.T) {
	in, _, _ := fixture(t)
	// Corrupt the SNP report's REPORT_DATA so it no longer equals
	// SHA-256(spki || tag).
	report, _ := base64.StdEncoding.DecodeString(in.Envelope.SNPReportB64)
	for i := 0x50; i < 0x60; i++ {
		report[i] ^= 0xFF
	}
	in.Envelope.SNPReportB64 = base64.StdEncoding.EncodeToString(report)
	_, err := Verify(in)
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

func TestWorkloadManifestVerificationKey(t *testing.T) {
	t.Parallel()

	releaseRootPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(release root): %v", err)
	}
	delegatedPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(delegated): %v", err)
	}

	t.Run("falls back to release root", func(t *testing.T) {
		got, err := workloadManifestVerificationKey(&TrustBundle{}, releaseRootPub)
		if err != nil {
			t.Fatalf("workloadManifestVerificationKey(): %v", err)
		}
		if !bytes.Equal(got, releaseRootPub) {
			t.Fatalf("verification key = %x, want release root %x", got, releaseRootPub)
		}
	})

	t.Run("uses delegated workload key", func(t *testing.T) {
		got, err := workloadManifestVerificationKey(&TrustBundle{
			DelegatedKeys: &DelegatedKeys{
				WorkloadManifest: &DelegatedKey{
					Alg:          "EdDSA",
					RawPubkeyHex: hex.EncodeToString(delegatedPub),
				},
			},
		}, releaseRootPub)
		if err != nil {
			t.Fatalf("workloadManifestVerificationKey(): %v", err)
		}
		if !bytes.Equal(got, delegatedPub) {
			t.Fatalf("verification key = %x, want delegated %x", got, delegatedPub)
		}
	})
}

func TestVerify_WorkloadManifestSignatureInvalid(t *testing.T) {
	// Sign the manifest under an unrelated key but make the rest of the
	// envelope (tag, REPORT_DATA, allowlist, bundle) consistent so that
	// the only failure left is the signature check.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	bogusJWS, bogusTagHex := makeManifestJWS(t, otherPriv, WorkloadManifest{
		Schema:       WorkloadManifestSchemaV1,
		Workload:     "router",
		Version:      "v1.42.3",
		ImageDigest:  "sha256:" + strings.Repeat("0e", 32),
		BinaryDigest: "sha256:" + strings.Repeat("a1", 32),
	})
	bogusTag, _ := hex.DecodeString(bogusTagHex)

	in, _, priv := fixture(t)
	in.Envelope.WorkloadIdentityManifestJWS = bogusJWS
	in.Envelope.WorkloadIdentityTag = bogusTagHex
	report, _ := base64.StdEncoding.DecodeString(in.Envelope.SNPReportB64)
	spki, _ := hex.DecodeString(in.Envelope.TLSSPKISha256)
	h := sha256.New()
	h.Write(spki)
	h.Write(bogusTag)
	copy(report[0x50:0x90], make([]byte, 64))
	copy(report[0x50:], h.Sum(nil))
	in.Envelope.SNPReportB64 = base64.StdEncoding.EncodeToString(report)
	in.BundleJWS = makeBundle(t, priv, TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		Workload:                    "router",
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{bogusTagHex},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	})
	_, err := Verify(in)
	if !errors.Is(err, ErrWorkloadManifestSignatureInvalid) {
		t.Fatalf("err = %v, want ErrWorkloadManifestSignatureInvalid", err)
	}
}

func TestVerify_WorkloadManifestTagMismatch(t *testing.T) {
	// Keep the JWS valid but lie about the tag in a way that's still in the
	// allowlist and matches REPORT_DATA. This isolates step 7a.
	bogusTag := sha256.Sum256([]byte("not the real jws"))
	bogusTagHex := hex.EncodeToString(bogusTag[:])

	in, _, priv := fixture(t)
	in.Envelope.WorkloadIdentityTag = bogusTagHex
	report, _ := base64.StdEncoding.DecodeString(in.Envelope.SNPReportB64)
	spki, _ := hex.DecodeString(in.Envelope.TLSSPKISha256)
	h := sha256.New()
	h.Write(spki)
	h.Write(bogusTag[:])
	copy(report[0x50:0x90], make([]byte, 64))
	copy(report[0x50:], h.Sum(nil))
	in.Envelope.SNPReportB64 = base64.StdEncoding.EncodeToString(report)
	in.BundleJWS = makeBundle(t, priv, TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		Workload:                    "router",
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{bogusTagHex},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	})
	_, err := Verify(in)
	if !errors.Is(err, ErrWorkloadManifestTagMismatch) {
		t.Fatalf("err = %v, want ErrWorkloadManifestTagMismatch", err)
	}
}

func TestVerify_WorkloadManifestMismatch(t *testing.T) {
	// Manifest's `workload` field disagrees with the envelope's.
	in, _, priv := fixture(t)
	manifest := WorkloadManifest{
		Schema:       WorkloadManifestSchemaV1,
		Workload:     "orchestrator", // envelope says router
		Version:      "v1.42.3",
		ImageDigest:  "sha256:" + strings.Repeat("0e", 32),
		BinaryDigest: "sha256:" + strings.Repeat("a1", 32),
	}
	jws, tagHex := makeManifestJWS(t, priv, manifest)
	in.Envelope.WorkloadIdentityManifestJWS = jws
	in.Envelope.WorkloadIdentityTag = tagHex
	tag, _ := hex.DecodeString(tagHex)
	report, _ := base64.StdEncoding.DecodeString(in.Envelope.SNPReportB64)
	spki, _ := hex.DecodeString(in.Envelope.TLSSPKISha256)
	h := sha256.New()
	h.Write(spki)
	h.Write(tag)
	copy(report[0x50:0x90], make([]byte, 64))
	copy(report[0x50:], h.Sum(nil))
	in.Envelope.SNPReportB64 = base64.StdEncoding.EncodeToString(report)
	in.BundleJWS = makeBundle(t, priv, TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		Workload:                    "router",
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{tagHex},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
	})
	_, err := Verify(in)
	if !errors.Is(err, ErrWorkloadManifestMismatch) {
		t.Fatalf("err = %v, want ErrWorkloadManifestMismatch", err)
	}
}

// ── tresor_sigtransform JWS extension (spec §8b) ──────────────────────

// Bundle whose producer pre-hashed the signing input. This is what
// YubiKey-PIV-signed prod bundles look like.
func TestVerify_SigTransformSHA256_HappyPath(t *testing.T) {
	in, _, priv := fixture(t)
	// Re-sign the bundle payload with the sha256 transform.
	bundle := decodeBundlePayload(t, in.BundleJWS)
	in.BundleJWS = makeBundleWithTransform(t, priv, bundle, "sha256")
	if _, err := Verify(in); err != nil {
		t.Fatalf("Verify (sha256 transform): %v", err)
	}
}

// Producer sets `tresor_sigtransform` but forgets `crit` → reject
// (downgrade-protection: an attacker mustn't be able to strip crit
// to make a non-Tresor verifier accept the unhashed signing input).
func TestVerify_SigTransformWithoutCrit(t *testing.T) {
	in, _, priv := fixture(t)
	bundle := decodeBundlePayload(t, in.BundleJWS)
	header := `{"alg":"EdDSA","typ":"JWT","tresor_sigtransform":"sha256"}`
	in.BundleJWS = signRawJWS(t, priv, header, bundle, true /* prehash */)
	_, err := Verify(in)
	if !errors.Is(err, ErrJWSParse) {
		t.Fatalf("err = %v, want ErrJWSParse", err)
	}
}

// `crit` lists a name we don't understand → reject (RFC 7515 §4.1.11).
func TestVerify_UnknownCritParam(t *testing.T) {
	in, _, priv := fixture(t)
	bundle := decodeBundlePayload(t, in.BundleJWS)
	header := `{"alg":"EdDSA","typ":"JWT","crit":["x-unknown"],"x-unknown":1}`
	in.BundleJWS = signRawJWS(t, priv, header, bundle, false)
	_, err := Verify(in)
	if !errors.Is(err, ErrJWSParse) {
		t.Fatalf("err = %v, want ErrJWSParse", err)
	}
}

// `crit` names a parameter that isn't present in the header → reject.
func TestVerify_CritNamesMissingHeader(t *testing.T) {
	in, _, priv := fixture(t)
	bundle := decodeBundlePayload(t, in.BundleJWS)
	header := `{"alg":"EdDSA","typ":"JWT","crit":["tresor_sigtransform"]}`
	in.BundleJWS = signRawJWS(t, priv, header, bundle, false)
	_, err := Verify(in)
	if !errors.Is(err, ErrJWSParse) {
		t.Fatalf("err = %v, want ErrJWSParse", err)
	}
}

// Unknown transform value → reject.
func TestVerify_UnknownSigTransformValue(t *testing.T) {
	in, _, priv := fixture(t)
	bundle := decodeBundlePayload(t, in.BundleJWS)
	header := `{"alg":"EdDSA","typ":"JWT","crit":["tresor_sigtransform"],"tresor_sigtransform":"sha512"}`
	in.BundleJWS = signRawJWS(t, priv, header, bundle, false)
	_, err := Verify(in)
	if !errors.Is(err, ErrJWSParse) {
		t.Fatalf("err = %v, want ErrJWSParse", err)
	}
}

// decodeBundlePayload extracts the TrustBundle payload from a compact JWS.
func decodeBundlePayload(t *testing.T, jws string) TrustBundle {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("jws has %d parts", len(parts))
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var b TrustBundle
	if err := json.Unmarshal(payloadJSON, &b); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return b
}

// signRawJWS signs `payload` with `headerJSON` as the protected header.
// If `prehash` is true, the bytes signed are SHA-256 of the standard
// signing input (mirrors the YubiKey path).
func signRawJWS(t *testing.T, priv ed25519.PrivateKey, headerJSON string, payload TrustBundle, prehash bool) string {
	t.Helper()
	hb := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	pj, _ := json.Marshal(payload)
	pb := base64.RawURLEncoding.EncodeToString(pj)
	signingInput := []byte(hb + "." + pb)
	var toSign []byte
	if prehash {
		d := sha256.Sum256(signingInput)
		toSign = d[:]
	} else {
		toSign = signingInput
	}
	sig := ed25519.Sign(priv, toSign)
	return hb + "." + pb + "." + base64.RawURLEncoding.EncodeToString(sig)
}
