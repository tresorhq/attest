package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tresorhq/attest/go/receipts"
)

func genCLIReceiptKey(t *testing.T) (*ecdsa.PrivateKey, *receipts.JWK) {
	t.Helper()
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	b64url := base64.RawURLEncoding.EncodeToString
	jwk := &receipts.JWK{
		Kty: "EC",
		Crv: "P-256",
		X:   b64url(pk.PublicKey.X.Bytes()),
		Y:   b64url(pk.PublicKey.Y.Bytes()),
		Kid: "test-key-1",
	}
	return pk, jwk
}

func signCLIReceiptJWS(t *testing.T, pk *ecdsa.PrivateKey, kid string, payload []byte) string {
	t.Helper()
	b64url := base64.RawURLEncoding.EncodeToString
	hdr, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid, "typ": "JOSE"})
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

func TestRunSubcommandHelpExitsZero(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		wantUsage string
	}{
		{
			name:      "receipt",
			args:      []string{"receipt", "--help"},
			wantUsage: "Usage of receipt:",
		},
		{
			name:      "jwks",
			args:      []string{"jwks", "--help"},
			wantUsage: "Usage of jwks:",
		},
		{
			name:      "attest",
			args:      []string{"attest", "--help"},
			wantUsage: "Usage of attest:",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var stdout bytes.Buffer
			var stderr bytes.Buffer

			exitCode := run(test.args, &stdout, &stderr)
			if exitCode != 0 {
				t.Fatalf("run(%v) exit code = %d, want 0", test.args, exitCode)
			}
			if stdout.Len() != 0 {
				t.Fatalf("run(%v) wrote unexpected stdout: %q", test.args, stdout.String())
			}
			if !strings.Contains(stderr.String(), test.wantUsage) {
				t.Fatalf("run(%v) stderr = %q, want usage %q", test.args, stderr.String(), test.wantUsage)
			}
		})
	}
}

func TestRunReceiptAcceptsAPIResponse(t *testing.T) {
	t.Parallel()

	pk, jwk := genCLIReceiptKey(t)
	now := time.Now().UTC()
	payload, err := json.Marshal(receipts.ModelReceipt{
		SchemaVersion:      receipts.SchemaVersion,
		ReceiptType:        receipts.ReceiptTypeModel,
		EnclaveMeasurement: "sha256:abc123",
		PolicyHash:         "sha256:policy456",
		SelectedModel: receipts.ModelInfo{
			Provider: "redpill",
			ModelID:  "gpt-oss-120b",
		},
		IssuedAt:  now.Format(time.RFC3339),
		ExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	jws := signCLIReceiptJWS(t, pk, jwk.Kid, payload)

	jwksBody, err := json.Marshal(&receipts.JWKS{Keys: []receipts.JWK{*jwk}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	defer jwksServer.Close()

	apiResponse, err := json.Marshal(map[string]string{
		"id":      "rec_test123",
		"receipt": jws,
	})
	if err != nil {
		t.Fatalf("marshal api response: %v", err)
	}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(receiptPath, apiResponse, 0o600); err != nil {
		t.Fatalf("write receipt file: %v", err)
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := run([]string{"receipt", "--jwks-url", jwksServer.URL, receiptPath}, &stdout, &stderr)
	if exitCode != 0 {
		t.Fatalf("run exit code = %d, stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
	if !strings.Contains(stdout.String(), "PASS") {
		t.Fatalf("stdout = %q, want PASS", stdout.String())
	}
	if strings.Contains(stdout.String(), "Warning:") {
		t.Fatalf("stdout = %q, unexpected warning path", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Receipt type:  model") {
		t.Fatalf("stdout = %q, want model receipt type", stdout.String())
	}

	// A validly signed receipt that fails a field check must not exit 0.
	stdout.Reset()
	stderr.Reset()
	exitCode = run([]string{"receipt", "--jwks-url", jwksServer.URL, "--measurement", "sha256:other", receiptPath}, &stdout, &stderr)
	if exitCode != 1 || !strings.Contains(stderr.String(), "enclave_measurement") || !strings.Contains(stdout.String(), "FAIL  payload") {
		t.Fatalf("mismatched measurement: exit %d, stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
}

func TestRunReceiptAcceptsRouterReceiptInferenceAttestation(t *testing.T) {
	t.Parallel()

	pk, jwk := genCLIReceiptKey(t)
	now := time.Now().UTC()
	payload, err := json.Marshal(receipts.RouterReceipt{
		JTI:              "rec_router_123",
		IAT:              now.Unix(),
		RoutedModel:      "eu/tresor/kimi-k2.5",
		PromptTokens:     12,
		CompletionTokens: 3,
		RequestDigest:    "sha256:req123",
		ResponseDigest:   "sha256:res456",
		DigestVersion:    1,
		RouterAttestation: &receipts.AttestationInfo{
			TEE:         "sev-snp",
			Measurement: "sha256:abc123",
			Verified:    true,
		},
		InferenceAttestation: &receipts.AttestationInfo{
			Provider:            "tinfoil",
			TEE:                 "tinfoil",
			Verified:            true,
			AttestationStrength: "message",
			MessageAttestation: map[string]any{
				"source": "tinfoil-sdk-session",
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	jws := signCLIReceiptJWS(t, pk, jwk.Kid, payload)

	jwksBody, err := json.Marshal(&receipts.JWKS{Keys: []receipts.JWK{*jwk}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	defer jwksServer.Close()

	apiResponse, err := json.Marshal(map[string]string{
		"id":      "rec_test_router_123",
		"receipt": jws,
	})
	if err != nil {
		t.Fatalf("marshal api response: %v", err)
	}
	receiptPath := filepath.Join(t.TempDir(), "receipt.json")
	if err := os.WriteFile(receiptPath, apiResponse, 0o600); err != nil {
		t.Fatalf("write receipt file: %v", err)
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	exitCode := run([]string{"receipt", "--jwks-url", jwksServer.URL, receiptPath}, &stdout, &stderr)
	if exitCode != 0 {
		t.Fatalf("run exit code = %d, stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
	if !strings.Contains(stdout.String(), "PASS") {
		t.Fatalf("stdout = %q, want PASS", stdout.String())
	}
	if strings.Contains(stdout.String(), "Warning:") {
		t.Fatalf("stdout = %q, unexpected warning path", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Receipt type:  router") {
		t.Fatalf("stdout = %q, want router receipt type", stdout.String())
	}
}
func TestLoadReleaseRootKey(t *testing.T) {
	bundled, err := loadReleaseRootKey("")
	if err != nil {
		t.Fatalf("bundled key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(bundled)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// The forms the key is published in: hex file, PEM file, raw bytes.
	forms := map[string][]byte{
		"hex": []byte(hex.EncodeToString(bundled) + "\n"),
		"pem": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
		"raw": bundled,
	}
	for name, data := range forms {
		path := filepath.Join(t.TempDir(), "release-root.pub")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		got, err := loadReleaseRootKey(path)
		if err != nil || !got.Equal(bundled) {
			t.Errorf("%s: got %x, err %v", name, got, err)
		}
	}
}

func TestRunAttestRejectsNonHTTPTrustBundleURLFromEnvelope(t *testing.T) {
	for _, location := range []string{"/dev/zero", "-", "file:///etc/hosts", "HTTPS:relative"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			json.NewEncoder(w).Encode(map[string]string{"trust_bundle_url": location})
		}))
		var stdout, stderr bytes.Buffer
		exitCode := run([]string{"attest", "--url", srv.URL}, &stdout, &stderr)
		srv.Close()
		if exitCode != 1 || !strings.Contains(stderr.String(), "envelope trust_bundle_url") {
			t.Errorf("%q: exit %d, stderr %q", location, exitCode, stderr.String())
		}
	}
}

func TestRunReceiptWithoutKeySourceFails(t *testing.T) {
	pk, jwk := genCLIReceiptKey(t)
	now := time.Now().UTC()
	payload, _ := json.Marshal(receipts.ModelReceipt{
		SchemaVersion:      receipts.SchemaVersion,
		ReceiptType:        receipts.ReceiptTypeModel,
		EnclaveMeasurement: "sha256:abc123",
		PolicyHash:         "sha256:policy456",
		SelectedModel:      receipts.ModelInfo{Provider: "p", ModelID: "m"},
		IssuedAt:           now.Format(time.RFC3339),
		ExpiresAt:          now.Add(5 * time.Minute).Format(time.RFC3339),
	})
	receiptPath := filepath.Join(t.TempDir(), "receipt.jws")
	if err := os.WriteFile(receiptPath, []byte(signCLIReceiptJWS(t, pk, jwk.Kid, payload)), 0o600); err != nil {
		t.Fatalf("write receipt: %v", err)
	}

	// No --jwks-url and no trust bundle in the receipt: nothing to verify with.
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{"receipt", receiptPath}, &stdout, &stderr)
	if exitCode != 1 || !strings.Contains(stderr.String(), "no key to verify the signature with") {
		t.Fatalf("exit %d, stdout=%q stderr=%q", exitCode, stdout.String(), stderr.String())
	}
}
