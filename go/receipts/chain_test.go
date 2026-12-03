package receipts

import (
	"context"
	"crypto/ecdsa"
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

	"github.com/tresorhq/attest/go/attest"
)

const chainMeasurement = "5b0ce64ad1c1f6375dbda5f760b98526ca1bcf91b8195091afc28e7b024251d68fe32e05af34048d6607678cd23283ff"

// chain is a release root, a trust bundle it signed, a workload manifest
// signed by the bundle's delegated key, and a receipt key the bundle lists.
type chain struct {
	rootPub      ed25519.PublicKey
	rootPriv     ed25519.PrivateKey
	manifestPriv ed25519.PrivateKey
	receiptKey   *ecdsa.PrivateKey
	jwk          *JWK
	bundle       attest.TrustBundle
	manifestJWS  string
	tag          string
}

func signEdDSA(t *testing.T, priv ed25519.PrivateKey, payload any) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	input := b64([]byte(`{"alg":"EdDSA","typ":"JWT"}`)) + "." + b64(body)
	return input + "." + b64(ed25519.Sign(priv, []byte(input)))
}

func newChain(t *testing.T, workload string) *chain {
	t.Helper()
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	manifestPub, manifestPriv, _ := ed25519.GenerateKey(rand.Reader)
	receiptKey, jwk := genTestKey(t)

	c := &chain{rootPub: rootPub, rootPriv: rootPriv, manifestPriv: manifestPriv, receiptKey: receiptKey, jwk: jwk}
	c.manifestJWS = signEdDSA(t, manifestPriv, attest.WorkloadManifest{
		Schema:      attest.WorkloadManifestSchemaV1,
		Workload:    workload,
		Version:     "v1",
		ImageDigest: "sha256:1111",
	})
	sum := sha256.Sum256([]byte(c.manifestJWS))
	c.tag = hex.EncodeToString(sum[:])

	now := time.Now().UTC()
	c.bundle = attest.TrustBundle{
		Schema:                      attest.TrustBundleSchemaV1,
		Version:                     7,
		Workload:                    workload,
		IssuedAt:                    now.Add(-time.Hour).Format(time.RFC3339),
		ValidUntil:                  now.Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{chainMeasurement},
		AllowedWorkloadIdentityTags: []string{c.tag},
		ReceiptJWKS:                 map[string]any{"keys": []any{map[string]any{"kty": jwk.Kty, "crv": jwk.Crv, "kid": jwk.Kid, "x": jwk.X, "y": jwk.Y}}},
		DelegatedKeys: &attest.DelegatedKeys{WorkloadManifest: &attest.DelegatedKey{
			Kid: "delegated", Alg: "EdDSA", RawPubkeyHex: hex.EncodeToString(manifestPub),
		}},
	}
	return c
}

func (c *chain) bundleJWS(t *testing.T) string {
	t.Helper()
	return signEdDSA(t, c.rootPriv, c.bundle)
}

func (c *chain) routerReceipt(t *testing.T) *RouterReceipt {
	t.Helper()
	r := testRouterReceipt()
	r.RouterAttestation = &AttestationInfo{
		TEE:                         "snp",
		Measurement:                 chainMeasurement,
		WorkloadIdentityTag:         c.tag,
		WorkloadIdentityManifestJWS: c.manifestJWS,
		TrustBundleJWS:              c.bundleJWS(t),
		Verified:                    true,
	}
	return &r
}

func (c *chain) modelReceipt(t *testing.T) *ModelReceipt {
	t.Helper()
	r := testModelReceipt()
	r.EnclaveMeasurement = chainMeasurement
	r.Workload = c.bundle.Workload
	r.WorkloadIdentityTag = c.tag
	r.WorkloadIdentityManifestJWS = c.manifestJWS
	r.TrustBundleJWS = c.bundleJWS(t)
	r.ProviderAttestation = map[string]any{"provider": "tinfoil", "verified": true}
	return &r
}

func (c *chain) sign(t *testing.T, receipt any) *JWSEnvelope {
	t.Helper()
	payload, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}
	return &JWSEnvelope{JWS: signTestJWS(t, c.receiptKey, c.jwk.Kid, payload)}
}

func checkByName(t *testing.T, result *VerifyResult, name string) Check {
	t.Helper()
	for _, c := range result.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no %q check in %+v", name, result.Checks)
	return Check{}
}

func TestVerifierFullChainFromBundleKey(t *testing.T) {
	for _, tc := range []struct {
		name    string
		receipt func(*chain) any
		kind    string
	}{
		{"router", func(c *chain) any { return c.routerReceipt(t) }, ReceiptTypeRouter},
		{"model", func(c *chain) any { return c.modelReceipt(t) }, ReceiptTypeModel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newChain(t, "workload-"+tc.name)
			// No JWKS: the signing key has to come from the trust bundle.
			v := NewVerifier(WithReleaseRoot(c.rootPub), WithStrict())
			result, err := v.VerifyEnvelope(context.Background(), c.sign(t, tc.receipt(c)))
			if err != nil {
				t.Fatalf("VerifyEnvelope: %v", err)
			}
			if result.ReceiptType != tc.kind {
				t.Errorf("receipt type = %q, want %q", result.ReceiptType, tc.kind)
			}
			for _, check := range result.Checks {
				if check.Status != CheckPassed {
					t.Errorf("%s = %s (%s), want pass", check.Name, check.Status, check.Detail)
				}
			}
			if len(result.Checks) != 7 {
				t.Errorf("got %d checks, want 7: %+v", len(result.Checks), result.Checks)
			}
		})
	}
}

func TestVerifierChainFailures(t *testing.T) {
	_, otherRootPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherManifestPriv, _ := ed25519.GenerateKey(rand.Reader)

	cases := []struct {
		name   string
		mutate func(t *testing.T, c *chain, r *RouterReceipt)
		failed string
	}{
		{"measurement not allowed", func(_ *testing.T, _ *chain, r *RouterReceipt) {
			r.RouterAttestation.Measurement = strings.Repeat("00", 48)
		}, CheckMeasurement},
		{"tag not allowed", func(t *testing.T, c *chain, r *RouterReceipt) {
			c.bundle.AllowedWorkloadIdentityTags = []string{strings.Repeat("ab", 32)}
			r.RouterAttestation.TrustBundleJWS = c.bundleJWS(t)
		}, CheckWorkloadManifest},
		{"manifest signed by another key", func(t *testing.T, c *chain, r *RouterReceipt) {
			forged := signEdDSA(t, otherManifestPriv, attest.WorkloadManifest{Schema: attest.WorkloadManifestSchemaV1, Workload: c.bundle.Workload})
			sum := sha256.Sum256([]byte(forged))
			c.bundle.AllowedWorkloadIdentityTags = []string{hex.EncodeToString(sum[:])}
			r.RouterAttestation.WorkloadIdentityManifestJWS = forged
			r.RouterAttestation.WorkloadIdentityTag = hex.EncodeToString(sum[:])
			r.RouterAttestation.TrustBundleJWS = c.bundleJWS(t)
		}, CheckWorkloadManifest},
		{"bundle signed by another root", func(t *testing.T, c *chain, r *RouterReceipt) {
			r.RouterAttestation.TrustBundleJWS = signEdDSA(t, otherRootPriv, c.bundle)
		}, CheckTrustBundle},
		{"bundle expired when the receipt was issued", func(t *testing.T, c *chain, r *RouterReceipt) {
			c.bundle.ValidUntil = time.Now().Add(-30 * time.Minute).UTC().Format(time.RFC3339)
			r.RouterAttestation.TrustBundleJWS = c.bundleJWS(t)
		}, CheckTrustBundle},
		{"bundle issued after the receipt", func(t *testing.T, c *chain, r *RouterReceipt) {
			c.bundle.IssuedAt = time.Now().Add(30 * time.Minute).UTC().Format(time.RFC3339)
			r.RouterAttestation.TrustBundleJWS = c.bundleJWS(t)
		}, CheckTrustBundle},
		{"signing key not the one the bundle lists", func(t *testing.T, c *chain, r *RouterReceipt) {
			_, other := genTestKey(t)
			c.bundle.ReceiptJWKS = map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": other.Kid, "x": other.X, "y": other.Y}}}
			r.RouterAttestation.TrustBundleJWS = c.bundleJWS(t)
		}, CheckSigningKey},
		{"inference hop not verified", func(_ *testing.T, _ *chain, r *RouterReceipt) {
			r.InferenceAttestation.Verified = false
		}, CheckInferenceAttestation},
		{"router hop recorded as not verified", func(_ *testing.T, _ *chain, r *RouterReceipt) {
			r.RouterAttestation.Verified = false
		}, CheckAttestation},
		{"negative iat", func(_ *testing.T, _ *chain, r *RouterReceipt) {
			r.IAT = -1
		}, CheckPayload},
		{"no issuance time", func(_ *testing.T, _ *chain, r *RouterReceipt) {
			r.IAT = 0
		}, CheckTrustBundle},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newChain(t, "router")
			receipt := c.routerReceipt(t)
			tc.mutate(t, c, receipt)

			v := NewVerifier(WithReleaseRoot(c.rootPub))
			v.SetJWKS(&JWKS{Keys: []JWK{*c.jwk}})
			result, err := v.VerifyEnvelope(context.Background(), c.sign(t, receipt))

			if err == nil {
				t.Fatalf("verification passed, want a failed %q check", tc.failed)
			}
			if result == nil || checkByName(t, result, tc.failed).Status != CheckFailed {
				t.Fatalf("result does not report %q as failed: %+v", tc.failed, result)
			}
		})
	}
}

func TestVerifierRejectsBundleForAnotherWorkload(t *testing.T) {
	c := newChain(t, "router")
	receipt := c.modelReceipt(t)
	receipt.Workload = "orchestrator"

	v := NewVerifier(WithReleaseRoot(c.rootPub))
	v.SetJWKS(&JWKS{Keys: []JWK{*c.jwk}})
	_, err := v.VerifyEnvelope(context.Background(), c.sign(t, receipt))
	var checkErr *CheckError
	if !errors.As(err, &checkErr) || checkErr.Check.Name != CheckTrustBundle {
		t.Fatalf("err = %v, want a failed trust bundle check", err)
	}
}

func TestVerifierSkippedChecksFailOnlyWhenStrict(t *testing.T) {
	c := newChain(t, "router")
	receipt := c.routerReceipt(t)
	receipt.RouterAttestation.Measurement = ""
	env := c.sign(t, receipt)

	lenient := NewVerifier(WithReleaseRoot(c.rootPub))
	result, err := lenient.VerifyEnvelope(context.Background(), env)
	if err != nil {
		t.Fatalf("lenient VerifyEnvelope: %v", err)
	}
	if got := checkByName(t, result, CheckMeasurement).Status; got != CheckSkipped {
		t.Fatalf("measurement = %s, want skipped", got)
	}

	strict := NewVerifier(WithReleaseRoot(c.rootPub), WithStrict())
	_, err = strict.VerifyEnvelope(context.Background(), env)
	var checkErr *CheckError
	if !errors.As(err, &checkErr) || checkErr.Check.Name != CheckMeasurement || checkErr.Check.Status != CheckSkipped {
		t.Fatalf("strict err = %v, want the skipped measurement check", err)
	}
}

func TestVerifierNeedsAKeySource(t *testing.T) {
	c := newChain(t, "router")
	c.bundle.ReceiptJWKS = map[string]any{"keys": []any{}}
	env := c.sign(t, c.routerReceipt(t))

	_, err := NewVerifier(WithReleaseRoot(c.rootPub)).VerifyEnvelope(context.Background(), env)
	if !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("err = %v, want ErrNoVerificationKey", err)
	}

	// Another failed check must not mask the missing key.
	unlisted := c.routerReceipt(t)
	unlisted.RouterAttestation.Measurement = strings.Repeat("00", 48)
	if _, err := NewVerifier(WithReleaseRoot(c.rootPub)).VerifyEnvelope(context.Background(), c.sign(t, unlisted)); !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("err = %v, want ErrNoVerificationKey", err)
	}

	// A bundle that fails verification is reported as that, not as a
	// missing key, so callers cannot mistake it for absent evidence.
	otherRoot, _, _ := ed25519.GenerateKey(rand.Reader)
	_, err = NewVerifier(WithReleaseRoot(otherRoot)).VerifyEnvelope(context.Background(), c.sign(t, newChain(t, "router").routerReceipt(t)))
	var checkErr *CheckError
	if errors.Is(err, ErrNoVerificationKey) || !errors.As(err, &checkErr) || checkErr.Check.Name != CheckTrustBundle {
		t.Fatalf("err = %v, want the failed trust bundle check", err)
	}

	// With a JWKS the receipt verifies, and the unanchored key is reported.
	v := NewVerifier(WithReleaseRoot(c.rootPub))
	v.SetJWKS(&JWKS{Keys: []JWK{*c.jwk}})
	result, err := v.VerifyEnvelope(context.Background(), env)
	if err != nil {
		t.Fatalf("VerifyEnvelope with JWKS: %v", err)
	}
	if got := checkByName(t, result, CheckSigningKey).Status; got != CheckSkipped {
		t.Fatalf("signing key = %s, want skipped", got)
	}
}

func TestVerifierMessageReceiptHops(t *testing.T) {
	orchestrator := newChain(t, "orchestrator")
	router := newChain(t, "router")

	base := func() *MessageReceipt {
		r := testMessageReceipt()
		r.EnclaveMeasurement = chainMeasurement
		r.Workload = "orchestrator"
		r.WorkloadIdentityTag = orchestrator.tag
		r.WorkloadIdentityManifestJWS = orchestrator.manifestJWS
		r.TrustBundleJWS = orchestrator.bundleJWS(t)
		r.TresorAttestation = map[string]any{"measurement": chainMeasurement, "policy_hash": r.PolicyHash}
		r.ProviderAttestation = map[string]any{"provider": "tinfoil", "verified": true}
		r.RouterAttestation = router.routerReceipt(t).RouterAttestation
		r.RouterReceipt = router.sign(t, router.routerReceipt(t)).JWS
		r.ProcessingSteps = []ProcessingStep{{Role: "planner", Model: "m", Verified: true}, {Role: "answer", Model: "m", Verified: true}}
		return &r
	}
	// Both chains must hang off one release root.
	router.rootPub, router.rootPriv = orchestrator.rootPub, orchestrator.rootPriv
	v := NewVerifier(WithReleaseRoot(orchestrator.rootPub), WithStrict())

	result, err := v.VerifyEnvelope(context.Background(), orchestrator.sign(t, base()))
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	for _, name := range []string{"router " + CheckTrustBundle, "router " + CheckWorkloadManifest, "router " + CheckMeasurement, CheckProcessingSteps, CheckRouterReceipt} {
		if c := checkByName(t, result, name); c.Status != CheckPassed {
			t.Errorf("%s = %s (%s), want pass", name, c.Status, c.Detail)
		}
	}

	for name, mutate := range map[string]func(*MessageReceipt){
		CheckProcessingSteps:         func(r *MessageReceipt) { r.ProcessingSteps[0].Verified = false },
		"router " + CheckMeasurement: func(r *MessageReceipt) { r.RouterAttestation.Measurement = strings.Repeat("00", 48) },
		CheckRouterReceipt:           func(r *MessageReceipt) { r.RouterReceipt = r.RouterReceipt[:len(r.RouterReceipt)-4] + "AAAA" },
		"router " + CheckAttestation: func(r *MessageReceipt) { r.RouterAttestation.Verified = false },
		CheckPayload:                 func(r *MessageReceipt) { r.TresorAttestation = map[string]any{"measurement": "other"} },
	} {
		receipt := base()
		mutate(receipt)
		result, err := v.VerifyEnvelope(context.Background(), orchestrator.sign(t, receipt))
		if err == nil || result == nil || checkByName(t, result, name).Status != CheckFailed {
			t.Errorf("%s: err = %v, want that check to fail", name, err)
		}
	}
}

func TestVerifierEmbeddedRouterReceiptMustBeTheReferencedRouterReceipt(t *testing.T) {
	orchestrator := newChain(t, "orchestrator")
	router := newChain(t, "router")
	router.rootPub, router.rootPriv = orchestrator.rootPub, orchestrator.rootPriv

	message := func() *MessageReceipt {
		r := testMessageReceipt()
		r.EnclaveMeasurement = chainMeasurement
		r.Workload = "orchestrator"
		r.WorkloadIdentityTag = orchestrator.tag
		r.WorkloadIdentityManifestJWS = orchestrator.manifestJWS
		r.TrustBundleJWS = orchestrator.bundleJWS(t)
		r.RouterReceipt = router.sign(t, router.routerReceipt(t)).JWS
		return &r
	}
	v := NewVerifier(WithReleaseRoot(orchestrator.rootPub))

	for name, mutate := range map[string]func(*MessageReceipt){
		"another receipt id":   func(r *MessageReceipt) { r.RouterReceiptID = "rec_other" },
		"not a router receipt": func(r *MessageReceipt) { r.RouterReceipt = orchestrator.sign(t, orchestrator.modelReceipt(t)).JWS },
		"bundle of another root": func(r *MessageReceipt) {
			foreign := newChain(t, "router")
			r.RouterReceipt = foreign.sign(t, foreign.routerReceipt(t)).JWS
		},
		"signed by a key the bundle does not list": func(r *MessageReceipt) {
			unlisted, _ := genTestKey(t)
			payload, _ := json.Marshal(router.routerReceipt(t))
			r.RouterReceipt = signTestJWS(t, unlisted, "unlisted-key", payload)
		},
	} {
		receipt := message()
		mutate(receipt)
		result, err := v.VerifyEnvelope(context.Background(), orchestrator.sign(t, receipt))
		if err == nil || result == nil || checkByName(t, result, CheckRouterReceipt).Status != CheckFailed {
			t.Errorf("%s: err = %v, want the router receipt check to fail", name, err)
		}
	}

	// An embedded receipt that could not be fully checked is not a pass.
	partial := message()
	incomplete := router.routerReceipt(t)
	incomplete.RouterAttestation.Measurement = ""
	partial.RouterReceipt = router.sign(t, incomplete).JWS
	result, err := v.VerifyEnvelope(context.Background(), orchestrator.sign(t, partial))
	if err != nil || checkByName(t, result, CheckRouterReceipt).Status != CheckSkipped {
		t.Fatalf("partial embedded receipt: err = %v, checks = %+v; want a skipped router receipt check", err, result)
	}

	// A message receipt with no router evidence and no steps passes only
	// when skipped checks are tolerated.
	bare := message()
	bare.RouterReceipt = ""
	result, err = v.VerifyEnvelope(context.Background(), orchestrator.sign(t, bare))
	if err != nil {
		t.Fatalf("lenient VerifyEnvelope: %v", err)
	}
	for _, name := range []string{"router " + CheckTrustBundle, CheckProcessingSteps} {
		if got := checkByName(t, result, name).Status; got != CheckSkipped {
			t.Errorf("%s = %s, want skipped", name, got)
		}
	}
}

func TestVerifierRouterReceiptIdentityConsistency(t *testing.T) {
	c := newChain(t, "router")
	v := NewVerifier(WithReleaseRoot(c.rootPub))

	receipt := c.routerReceipt(t)
	env := c.sign(t, receipt)
	env.ID = "rec_other"
	if result, err := v.VerifyEnvelope(context.Background(), env); err == nil || checkByName(t, result, CheckPayload).Status != CheckFailed {
		t.Fatalf("a receipt returned under another id must fail the payload check, err = %v", err)
	}
	env.ID = receipt.JTI
	if _, err := v.VerifyEnvelope(context.Background(), env); err != nil {
		t.Fatalf("matching id: %v", err)
	}

	receipt.ReceiptSignature = &SignatureInfo{Kid: "another-key"}
	if result, err := v.VerifyEnvelope(context.Background(), c.sign(t, receipt)); err == nil || checkByName(t, result, CheckPayload).Status != CheckFailed {
		t.Fatalf("a recorded kid that differs from the signing key must fail, err = %v", err)
	}
}

func TestVerifierRouterAttestationReceipt(t *testing.T) {
	c := newChain(t, "router")
	sample := func() *RouterAttestationReceipt {
		return &RouterAttestationReceipt{
			ReceiptType:       ReceiptTypeRouterAttestation,
			IAT:               time.Now().Unix(),
			ReceiptSignature:  &SignatureInfo{Kid: c.jwk.Kid},
			RouterAttestation: c.routerReceipt(t).RouterAttestation,
		}
	}
	v := NewVerifier(WithReleaseRoot(c.rootPub), WithStrict())

	// Fully verifiable offline, strict included: no upstream hop is expected.
	result, err := v.VerifyEnvelope(context.Background(), c.sign(t, sample()))
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if result.ReceiptType != ReceiptTypeRouterAttestation || len(result.Checks) != 6 {
		t.Fatalf("type %q, checks %+v", result.ReceiptType, result.Checks)
	}

	for name, mutate := range map[string]func(*RouterAttestationReceipt){
		CheckMeasurement: func(r *RouterAttestationReceipt) { r.RouterAttestation.Measurement = strings.Repeat("00", 48) },
		CheckPayload:     func(r *RouterAttestationReceipt) { r.RouterAttestation = nil },
		CheckAttestation: func(r *RouterAttestationReceipt) { r.RouterAttestation.Verified = false },
	} {
		if name == CheckPayload {
			wrongType := sample()
			wrongType.ReceiptType = "message"
			if errs := ValidateReceipt(wrongType, ValidateOptions{}); len(errs) == 0 || errs[0].Field != "receipt_type" {
				t.Errorf("a wrong receipt_type must be rejected, got %v", errs)
			}
		}
		receipt := sample()
		mutate(receipt)
		lenient := NewVerifier(WithReleaseRoot(c.rootPub))
		lenient.SetJWKS(&JWKS{Keys: []JWK{*c.jwk}})
		result, err := lenient.VerifyEnvelope(context.Background(), c.sign(t, receipt))
		if err == nil || result == nil || checkByName(t, result, name).Status != CheckFailed {
			t.Errorf("%s: err = %v, want that check to fail", name, err)
		}
	}

	// It cannot stand in for the router receipt of a request.
	orchestrator := newChain(t, "orchestrator")
	c.rootPub, c.rootPriv = orchestrator.rootPub, orchestrator.rootPriv
	m := testMessageReceipt()
	m.EnclaveMeasurement = chainMeasurement
	m.Workload = "orchestrator"
	m.WorkloadIdentityTag = orchestrator.tag
	m.WorkloadIdentityManifestJWS = orchestrator.manifestJWS
	m.TrustBundleJWS = orchestrator.bundleJWS(t)
	m.RouterReceipt = c.sign(t, sample()).JWS
	result, err = NewVerifier(WithReleaseRoot(orchestrator.rootPub)).VerifyEnvelope(context.Background(), orchestrator.sign(t, &m))
	if err == nil || checkByName(t, result, CheckRouterReceipt).Status != CheckFailed {
		t.Fatalf("an attestation receipt embedded as a router receipt must fail, err = %v", err)
	}
}
