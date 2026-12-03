package receipts

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func genTestKey(t *testing.T) (*ecdsa.PrivateKey, *JWK) {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	b64url := base64.RawURLEncoding.EncodeToString
	jwk := &JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   b64url(pk.PublicKey.X.Bytes()),
		Y:   b64url(pk.PublicKey.Y.Bytes()),
		Kid: "test-key-1",
	}
	return pk, jwk
}

func signTestJWS(t *testing.T, pk *ecdsa.PrivateKey, kid string, payload []byte) string {
	t.Helper()
	return signTestJWSWithHeader(t, pk, map[string]any{"alg": "ES256", "kid": kid, "typ": "JOSE"}, payload)
}

func signTestJWSWithHeader(t *testing.T, pk *ecdsa.PrivateKey, header map[string]any, payload []byte) string {
	t.Helper()
	b64url := base64.RawURLEncoding.EncodeToString
	hdr, _ := json.Marshal(header)
	headerB64 := b64url(hdr)
	payloadB64 := b64url(payload)
	signingInput := headerB64 + "." + payloadB64
	h := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, pk, h[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	rFixed := r.FillBytes(make([]byte, 32))
	sFixed := s.FillBytes(make([]byte, 32))
	sig := append(rFixed, sFixed...)
	return signingInput + "." + b64url(sig)
}

func testModelReceipt() ModelReceipt {
	now := time.Now().UTC()
	return ModelReceipt{
		SchemaVersion:      SchemaVersion,
		ReceiptType:        ReceiptTypeModel,
		EnclaveMeasurement: "sha256:abc123",
		PolicyHash:         "sha256:policy456",
		SelectedModel:      ModelInfo{Provider: "redpill", ModelID: "gpt-oss-120b"},
		IssuedAt:           now.Format(time.RFC3339),
		ExpiresAt:          now.Add(5 * time.Minute).Format(time.RFC3339),
	}
}

func testMessageReceipt() MessageReceipt {
	now := time.Now().UTC()
	return MessageReceipt{
		SchemaVersion:      SchemaVersion,
		ReceiptType:        ReceiptTypeMessage,
		EnclaveMeasurement: "sha256:abc123",
		PolicyHash:         "sha256:policy456",
		Model:              ModelInfo{Provider: "tinfoil", ModelID: "llama-70b"},
		RequestDigest:      "deadbeef",
		ResponseDigest:     "cafebabe",
		IssuedAt:           now.Format(time.RFC3339),
		ExpiresAt:          now.Add(5 * time.Minute).Format(time.RFC3339),
	}
}

func testRouterReceipt() RouterReceipt {
	now := time.Now().UTC()
	return RouterReceipt{
		JTI:              "rec_router_123",
		IAT:              now.Unix(),
		RoutedModel:      "eu/tresor/kimi-k2.5",
		PromptTokens:     12,
		CompletionTokens: 3,
		RequestDigest:    "sha256:req123",
		ResponseDigest:   "sha256:res456",
		DigestVersion:    1,
		RouterAttestation: &AttestationInfo{
			TEE:         "sev-snp",
			Measurement: "sha256:abc123",
			Verified:    true,
		},
		InferenceAttestation: &AttestationInfo{
			Provider: "tinfoil",
			TEE:      "tinfoil",
			Verified: true,
		},
	}
}

// ---------------------------------------------------------------------------
// JWK.PublicKey
// ---------------------------------------------------------------------------

func TestJWKPublicKey(t *testing.T) {
	_, jwk := genTestKey(t)
	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if pub.Curve != elliptic.P256() {
		t.Fatal("expected P-256")
	}
}

func TestJWKPublicKeyBadCurve(t *testing.T) {
	jwk := &JWK{Kty: "EC", Crv: "P-384", X: "AA", Y: "AA", Kid: "k"}
	_, err := jwk.PublicKey()
	if err == nil {
		t.Fatal("expected error for unsupported curve")
	}
}

func TestJWKPublicKeyBadKty(t *testing.T) {
	jwk := &JWK{Kty: "RSA", Crv: "P-256", X: "AA", Y: "AA", Kid: "k"}
	_, err := jwk.PublicKey()
	if err == nil {
		t.Fatal("expected error for unsupported key type")
	}
}

func TestJWKPublicKeyBadPoint(t *testing.T) {
	b64url := base64.RawURLEncoding.EncodeToString
	badX := make([]byte, 32)
	badY := make([]byte, 32)
	badX[0] = 1
	badY[0] = 1
	jwk := &JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   b64url(badX),
		Y:   b64url(badY),
		Kid: "bad",
	}
	_, err := jwk.PublicKey()
	if err == nil {
		t.Fatal("expected error for point not on curve")
	}
}

// ---------------------------------------------------------------------------
// JWKS.FindKey
// ---------------------------------------------------------------------------

func TestJWKSFindKey(t *testing.T) {
	_, jwk := genTestKey(t)
	jwks := &JWKS{Keys: []JWK{*jwk}}

	found := jwks.FindKey("test-key-1")
	if found == nil {
		t.Fatal("expected to find key")
	}
	if jwks.FindKey("nonexistent") != nil {
		t.Fatal("expected nil for missing key")
	}
}

// ---------------------------------------------------------------------------
// VerifyJWS
// ---------------------------------------------------------------------------

func TestVerifyJWSRoundTrip(t *testing.T) {
	pk, jwk := genTestKey(t)
	receipt := testModelReceipt()
	payload, _ := json.Marshal(receipt)
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}

	got, err := VerifyJWS(pub, jws)
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}

	var parsed ModelReceipt
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if parsed.ReceiptType != ReceiptTypeModel {
		t.Fatalf("got receipt_type %q, want %q", parsed.ReceiptType, ReceiptTypeModel)
	}
	if parsed.SelectedModel.ModelID != "gpt-oss-120b" {
		t.Fatalf("got model_id %q", parsed.SelectedModel.ModelID)
	}
}

func TestVerifyJWSBadSignature(t *testing.T) {
	pk, jwk := genTestKey(t)
	payload, _ := json.Marshal(testModelReceipt())
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	otherPk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherPub := &otherPk.PublicKey

	_, err := VerifyJWS(otherPub, jws)
	if err == nil {
		t.Fatal("expected verification to fail with wrong key")
	}
}

func TestVerifyJWSMalformed(t *testing.T) {
	pk, _ := genTestKey(t)
	pub := &pk.PublicKey

	tests := []struct {
		name string
		jws  string
	}{
		{"no dots", "nodots"},
		{"one dot", "a.b"},
		{"bad base64 sig", "eyJhbGciOiJFUzI1NiJ9.eyJ0ZXN0IjoxfQ.not-valid-base64!!!"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyJWS(pub, tc.jws)
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestVerifyJWSRejectsCriticalHeader(t *testing.T) {
	pk, _ := genTestKey(t)
	jws := signTestJWSWithHeader(t, pk, map[string]any{"alg": "ES256", "crit": []string{"exp"}, "exp": 1}, []byte(`{}`))
	if _, err := VerifyJWS(&pk.PublicKey, jws); err == nil || !strings.Contains(err.Error(), "critical") {
		t.Fatalf("expected critical header rejection, got %v", err)
	}
}

func TestVerifyJWSWrongAlgorithm(t *testing.T) {
	pk, jwk := genTestKey(t)
	b64url := base64.RawURLEncoding.EncodeToString
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": jwk.Kid})
	payload, _ := json.Marshal(testModelReceipt())
	signingInput := b64url(hdr) + "." + b64url(payload)
	h := sha256.Sum256([]byte(signingInput))
	r, s, _ := ecdsa.Sign(rand.Reader, pk, h[:])
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	jws := signingInput + "." + b64url(sig)

	pub := &pk.PublicKey
	_, err := VerifyJWS(pub, jws)
	if err == nil {
		t.Fatal("expected error for wrong algorithm")
	}
}

// ---------------------------------------------------------------------------
// JWSHeader
// ---------------------------------------------------------------------------

func TestJWSHeader(t *testing.T) {
	pk, jwk := genTestKey(t)
	payload, _ := json.Marshal(testModelReceipt())
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	alg, kid, err := JWSHeader(jws)
	if err != nil {
		t.Fatalf("JWSHeader: %v", err)
	}
	if alg != "ES256" {
		t.Fatalf("alg = %q, want ES256", alg)
	}
	if kid != "test-key-1" {
		t.Fatalf("kid = %q, want test-key-1", kid)
	}
}

func TestJWSHeaderMalformed(t *testing.T) {
	_, _, err := JWSHeader("no-dots-at-all")
	if err == nil {
		t.Fatal("expected error")
	}
}

// ---------------------------------------------------------------------------
// FetchJWKS
// ---------------------------------------------------------------------------

func TestFetchJWKS(t *testing.T) {
	_, jwk := genTestKey(t)
	jwks := &JWKS{Keys: []JWK{*jwk}}
	body, _ := json.Marshal(jwks)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	got, err := FetchJWKS(context.Background(), srv.URL, nil)
	if err != nil {
		t.Fatalf("FetchJWKS: %v", err)
	}
	if len(got.Keys) != 1 {
		t.Fatalf("expected 1 key, got %d", len(got.Keys))
	}
	if got.Keys[0].Kid != "test-key-1" {
		t.Fatalf("kid = %q", got.Keys[0].Kid)
	}
}

func TestFetchJWKSError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := FetchJWKS(context.Background(), srv.URL, nil)
	if err == nil {
		t.Fatal("expected error")
	}
}

// ---------------------------------------------------------------------------
// ParseReceipt
// ---------------------------------------------------------------------------

func TestParseModelReceipt(t *testing.T) {
	r := testModelReceipt()
	data, _ := json.Marshal(r)
	parsed, err := ParseReceipt(data)
	if err != nil {
		t.Fatalf("ParseReceipt: %v", err)
	}
	mr, ok := parsed.(*ModelReceipt)
	if !ok {
		t.Fatalf("expected *ModelReceipt, got %T", parsed)
	}
	if mr.SelectedModel.Provider != "redpill" {
		t.Fatalf("provider = %q", mr.SelectedModel.Provider)
	}
}

func TestParseMessageReceipt(t *testing.T) {
	r := testMessageReceipt()
	data, _ := json.Marshal(r)
	parsed, err := ParseReceipt(data)
	if err != nil {
		t.Fatalf("ParseReceipt: %v", err)
	}
	mr, ok := parsed.(*MessageReceipt)
	if !ok {
		t.Fatalf("expected *MessageReceipt, got %T", parsed)
	}
	if mr.RequestDigest != "deadbeef" {
		t.Fatalf("request_digest = %q", mr.RequestDigest)
	}
}

func TestParseReceiptUnknownType(t *testing.T) {
	data := []byte(`{"receipt_type":"unknown","schema_version":"1.0.0"}`)
	_, err := ParseReceipt(data)
	if err == nil {
		t.Fatal("expected error for unknown receipt_type")
	}
}

func TestParseReceiptMissingType(t *testing.T) {
	data := []byte(`{"schema_version":"1.0.0"}`)
	_, err := ParseReceipt(data)
	if err == nil {
		t.Fatal("expected error for missing receipt_type")
	}
}

func TestParseRouterReceipt(t *testing.T) {
	r := testRouterReceipt()
	data, _ := json.Marshal(r)
	parsed, err := ParseReceipt(data)
	if err != nil {
		t.Fatalf("ParseReceipt: %v", err)
	}
	rr, ok := parsed.(*RouterReceipt)
	if !ok {
		t.Fatalf("expected *RouterReceipt, got %T", parsed)
	}
	if rr.RoutedModel != "eu/tresor/kimi-k2.5" {
		t.Fatalf("routed_model = %q", rr.RoutedModel)
	}
	if rr.InferenceAttestation == nil || rr.InferenceAttestation.Provider != "tinfoil" {
		t.Fatalf("inference_attestation = %#v", rr.InferenceAttestation)
	}
	if rr.ProviderAttestation == nil || rr.ProviderAttestation.Provider != "tinfoil" {
		t.Fatalf("provider_attestation compatibility = %#v", rr.ProviderAttestation)
	}
}

func TestParseRouterReceipt_LegacyProviderAlias(t *testing.T) {
	r := testRouterReceipt()
	r.InferenceAttestation = nil
	r.ProviderAttestation = &AttestationInfo{Provider: "redpill", TEE: "redpill", Verified: true}
	data, _ := json.Marshal(r)
	parsed, err := ParseReceipt(data)
	if err != nil {
		t.Fatalf("ParseReceipt: %v", err)
	}
	rr, ok := parsed.(*RouterReceipt)
	if !ok {
		t.Fatalf("expected *RouterReceipt, got %T", parsed)
	}
	if rr.InferenceAttestation == nil || rr.InferenceAttestation.Provider != "redpill" {
		t.Fatalf("inference_attestation compatibility = %#v", rr.InferenceAttestation)
	}
}

// ---------------------------------------------------------------------------
// ValidateReceipt
// ---------------------------------------------------------------------------

func TestValidateModelReceiptValid(t *testing.T) {
	r := testModelReceipt()
	errs := ValidateReceipt(&r, ValidateOptions{})
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
}

func TestValidateMessageReceiptValid(t *testing.T) {
	r := testMessageReceipt()
	errs := ValidateReceipt(&r, ValidateOptions{})
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
}

func TestValidateRouterReceiptValid(t *testing.T) {
	r := testRouterReceipt()
	errs := ValidateReceipt(&r, ValidateOptions{})
	if len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}
}

func TestValidateRouterReceiptMeasurementMismatch(t *testing.T) {
	r := testRouterReceipt()
	errs := ValidateReceipt(&r, ValidateOptions{ExpectedMeasurement: "sha256:different"})
	found := false
	for _, e := range errs {
		if e.Field == "enclave_measurement" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected enclave_measurement error, got %v", errs)
	}
}

func TestValidateReceiptExpiry(t *testing.T) {
	past := time.Now().Add(-48 * time.Hour).UTC()
	saved := testModelReceipt()
	saved.IssuedAt = past.Format(time.RFC3339)
	saved.ExpiresAt = past.Add(15 * time.Minute).Format(time.RFC3339)

	hasExpiryError := func(r ModelReceipt, opts ValidateOptions) bool {
		for _, e := range ValidateReceipt(&r, opts) {
			if e.Field == "expires_at" {
				return true
			}
		}
		return false
	}

	// A receipt saved two days ago is verified as of its issuance.
	if hasExpiryError(saved, ValidateOptions{}) {
		t.Error("a saved receipt past expires_at must verify by default")
	}
	if !hasExpiryError(saved, ValidateOptions{RequireFresh: true}) {
		t.Error("RequireFresh must reject a receipt past expires_at")
	}

	inverted := saved
	inverted.ExpiresAt = past.Add(-time.Minute).Format(time.RFC3339)
	if !hasExpiryError(inverted, ValidateOptions{}) {
		t.Error("expires_at before issued_at must be rejected")
	}
}

func TestValidateReceiptFutureIssued(t *testing.T) {
	r := testModelReceipt()
	future := time.Now().Add(10 * time.Minute).UTC()
	r.IssuedAt = future.Format(time.RFC3339)
	r.ExpiresAt = future.Add(5 * time.Minute).Format(time.RFC3339)

	errs := ValidateReceipt(&r, ValidateOptions{})
	found := false
	for _, e := range errs {
		if e.Field == "issued_at" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected issued_at error, got %v", errs)
	}
}

func TestValidateReceiptMeasurementMismatch(t *testing.T) {
	r := testModelReceipt()
	errs := ValidateReceipt(&r, ValidateOptions{
		ExpectedMeasurement: "sha256:different",
	})
	found := false
	for _, e := range errs {
		if e.Field == "enclave_measurement" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected enclave_measurement error, got %v", errs)
	}
}

func TestValidateReceiptPolicyMismatch(t *testing.T) {
	r := testModelReceipt()
	errs := ValidateReceipt(&r, ValidateOptions{
		ExpectedPolicyHash: "sha256:wrong",
	})
	found := false
	for _, e := range errs {
		if e.Field == "policy_hash" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected policy_hash error, got %v", errs)
	}
}

func TestValidateReceiptMissingFields(t *testing.T) {
	r := &ModelReceipt{}
	errs := ValidateReceipt(r, ValidateOptions{})
	if len(errs) == 0 {
		t.Fatal("expected validation errors for empty receipt")
	}
	fields := map[string]bool{}
	for _, e := range errs {
		fields[e.Field] = true
	}
	expected := []string{
		"schema_version", "enclave_measurement", "policy_hash",
		"issued_at", "expires_at",
		"selected_model.provider", "selected_model.model_id",
	}
	for _, f := range expected {
		if !fields[f] {
			t.Errorf("missing expected error for field %q; got fields: %v", f, fields)
		}
	}
}

func TestValidateMessageReceiptMissingDigests(t *testing.T) {
	r := &MessageReceipt{
		SchemaVersion:      SchemaVersion,
		ReceiptType:        ReceiptTypeMessage,
		EnclaveMeasurement: "m",
		PolicyHash:         "p",
		Model:              ModelInfo{Provider: "x", ModelID: "y"},
		IssuedAt:           time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:          time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
	}
	errs := ValidateReceipt(r, ValidateOptions{})
	fields := map[string]bool{}
	for _, e := range errs {
		fields[e.Field] = true
	}
	if !fields["request_digest"] {
		t.Error("expected request_digest error")
	}
	if !fields["response_digest"] {
		t.Error("expected response_digest error")
	}
}

func TestValidateReceiptSchemaVersion(t *testing.T) {
	cases := map[string]bool{
		"1.0.0": true, "1.4.0": true, "1.12.3": true,
		"2.0.0": false, "0.9.0": false, "1": false, "1.4": false, "1.x.0": false, "1.4.0-rc1": false,
	}
	for version, want := range cases {
		r := testModelReceipt()
		r.SchemaVersion = version
		accepted := true
		for _, e := range ValidateReceipt(&r, ValidateOptions{}) {
			if e.Field == "schema_version" {
				accepted = false
			}
		}
		if accepted != want {
			t.Errorf("schema_version %q: accepted=%v, want %v", version, accepted, want)
		}
	}
}

func TestValidateReceiptWithClockSkew(t *testing.T) {
	r := testModelReceipt()
	r.IssuedAt = time.Now().Add(30 * time.Second).UTC().Format(time.RFC3339)
	errs := ValidateReceipt(&r, ValidateOptions{ClockSkew: time.Minute})
	for _, e := range errs {
		if e.Field == "issued_at" {
			t.Fatalf("should not fail within clock skew: %v", e)
		}
	}
}

// ---------------------------------------------------------------------------
// Verifier (end-to-end)
// ---------------------------------------------------------------------------

func TestVerifierEndToEnd(t *testing.T) {
	pk, jwk := genTestKey(t)
	receipt := testModelReceipt()
	payload, _ := json.Marshal(receipt)
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	jwks := &JWKS{Keys: []JWK{*jwk}}
	jwksBody, _ := json.Marshal(jwks)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	defer srv.Close()

	v := NewVerifier(
		WithJWKSURL(srv.URL),
		WithExpectedMeasurement("sha256:abc123"),
		WithExpectedPolicyHash("sha256:policy456"),
	)

	env := &JWSEnvelope{
		JWS:     jws,
		Payload: json.RawMessage(payload),
	}

	result, err := v.VerifyEnvelope(context.Background(), env)
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if result.ReceiptType != ReceiptTypeModel {
		t.Fatalf("receipt_type = %q", result.ReceiptType)
	}
	if result.KeyID != "test-key-1" {
		t.Fatalf("kid = %q", result.KeyID)
	}
	mr, ok := result.Receipt.(*ModelReceipt)
	if !ok {
		t.Fatalf("expected *ModelReceipt, got %T", result.Receipt)
	}
	if mr.SelectedModel.Provider != "redpill" {
		t.Fatalf("provider = %q", mr.SelectedModel.Provider)
	}
}

func TestVerifierMessageReceipt(t *testing.T) {
	pk, jwk := genTestKey(t)
	receipt := testMessageReceipt()
	payload, _ := json.Marshal(receipt)
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	v := NewVerifier()
	v.SetJWKS(&JWKS{Keys: []JWK{*jwk}})

	env := &JWSEnvelope{
		JWS:     jws,
		Payload: json.RawMessage(payload),
	}

	result, err := v.VerifyEnvelope(context.Background(), env)
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if result.ReceiptType != ReceiptTypeMessage {
		t.Fatalf("receipt_type = %q", result.ReceiptType)
	}
}

func TestVerifierRouterReceiptCompat(t *testing.T) {
	pk, jwk := genTestKey(t)
	receipt := testRouterReceipt()
	payload, _ := json.Marshal(receipt)
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	v := NewVerifier(WithExpectedMeasurement("sha256:abc123"))
	v.SetJWKS(&JWKS{Keys: []JWK{*jwk}})

	env := &JWSEnvelope{
		JWS:     jws,
		Payload: json.RawMessage(payload),
	}

	result, err := v.VerifyEnvelope(context.Background(), env)
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if result.ReceiptType != ReceiptTypeRouter {
		t.Fatalf("receipt_type = %q", result.ReceiptType)
	}
	if _, ok := result.Receipt.(*RouterReceipt); !ok {
		t.Fatalf("expected *RouterReceipt, got %T", result.Receipt)
	}
}

func TestVerifierRaw(t *testing.T) {
	pk, jwk := genTestKey(t)
	receipt := testModelReceipt()
	payload, _ := json.Marshal(receipt)
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	v := NewVerifier()
	v.SetJWKS(&JWKS{Keys: []JWK{*jwk}})

	envelope, _ := json.Marshal(JWSEnvelope{
		JWS:     jws,
		Payload: json.RawMessage(payload),
	})

	result, err := v.VerifyRaw(context.Background(), envelope)
	if err != nil {
		t.Fatalf("VerifyRaw: %v", err)
	}
	if result.ReceiptType != ReceiptTypeModel {
		t.Fatalf("receipt_type = %q", result.ReceiptType)
	}
}

func TestVerifierBadSignatureEndToEnd(t *testing.T) {
	pk, jwk := genTestKey(t)
	receipt := testModelReceipt()
	payload, _ := json.Marshal(receipt)
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	// Use a different key with the same kid
	_, otherJWK := genTestKey(t)
	otherJWK.Kid = jwk.Kid

	v := NewVerifier()
	v.SetJWKS(&JWKS{Keys: []JWK{*otherJWK}})

	env := &JWSEnvelope{
		JWS:     jws,
		Payload: json.RawMessage(payload),
	}

	_, err := v.VerifyEnvelope(context.Background(), env)
	if err == nil {
		t.Fatal("expected error for bad signature")
	}
}

func TestVerifierNoJWKS(t *testing.T) {
	v := NewVerifier()
	env := &JWSEnvelope{JWS: "a.b.c", Payload: json.RawMessage(`{}`)}
	_, err := v.VerifyEnvelope(context.Background(), env)
	if err == nil {
		t.Fatal("expected error when no JWKS configured")
	}
}

func TestVerifierKeyRefreshOnMiss(t *testing.T) {
	pk, jwk := genTestKey(t)
	receipt := testModelReceipt()
	payload, _ := json.Marshal(receipt)
	jws := signTestJWS(t, pk, jwk.Kid, payload)

	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		jwks := &JWKS{Keys: []JWK{*jwk}}
		body, _ := json.Marshal(jwks)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	v := NewVerifier(WithJWKSURL(srv.URL))
	// Start with empty JWKS to trigger refresh
	v.SetJWKS(&JWKS{Keys: []JWK{}})

	env := &JWSEnvelope{
		JWS:     jws,
		Payload: json.RawMessage(payload),
	}

	result, err := v.VerifyEnvelope(context.Background(), env)
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if result.KeyID != jwk.Kid {
		t.Fatalf("kid = %q", result.KeyID)
	}
	if calls != 1 {
		t.Fatalf("expected 1 JWKS fetch (refresh), got %d", calls)
	}
}

// ---------------------------------------------------------------------------
// ValidationError.Error
// ---------------------------------------------------------------------------

func TestValidationErrorString(t *testing.T) {
	e := &ValidationError{Field: "policy_hash", Message: "mismatch"}
	s := e.Error()
	want := "receipts: validation error on policy_hash: mismatch"
	if s != want {
		t.Fatalf("got %q, want %q", s, want)
	}
}

// Ensure unused imports compile (big is used transitively via test helpers).
var _ = new(big.Int)
