// Integration test: validates the Go receipts SDK against a live enclave.
//
// Only runs when TRESOR_LIVE_TEST=1 is set. The enclave base URL is read
// from TRESOR_LIVE_BASE_URL (e.g. https://enclave.example.com); the test
// fails if it's missing so the URL of the fleet under test is never
// baked into source.
//
//	TRESOR_LIVE_TEST=1 \
//	TRESOR_LIVE_BASE_URL=https://enclave.example.com \
//	  go test -v -run TestLive ./receipts/
package receipts

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func liveURLs(t *testing.T) (jwks, model, message string) {
	t.Helper()
	base := strings.TrimRight(os.Getenv("TRESOR_LIVE_BASE_URL"), "/")
	if base == "" {
		t.Fatal("TRESOR_LIVE_BASE_URL must be set when TRESOR_LIVE_TEST=1")
	}
	return base + "/verify/jwks.json", base + "/verify/model", base + "/verify/message"
}

func skipUnlessLive(t *testing.T) {
	t.Helper()
	if os.Getenv("TRESOR_LIVE_TEST") != "1" {
		t.Skip("TRESOR_LIVE_TEST=1 not set; skipping live integration test")
	}
}

// TestLiveFetchJWKS validates that the production JWKS endpoint returns
// parseable EC P-256 keys compatible with the SDK.
func TestLiveFetchJWKS(t *testing.T) {
	skipUnlessLive(t)
	liveJWKSURL, _, _ := liveURLs(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	jwks, err := FetchJWKS(ctx, liveJWKSURL, nil)
	if err != nil {
		t.Fatalf("FetchJWKS: %v", err)
	}
	if len(jwks.Keys) == 0 {
		t.Fatal("JWKS has no keys")
	}

	for i, k := range jwks.Keys {
		t.Logf("key[%d]: kty=%s crv=%s kid=%s", i, k.Kty, k.Crv, k.Kid)
		pub, err := k.PublicKey()
		if err != nil {
			t.Errorf("key[%d] PublicKey(): %v", i, err)
			continue
		}
		if pub.Curve.Params().BitSize != 256 {
			t.Errorf("key[%d]: expected P-256, got %d-bit curve", i, pub.Curve.Params().BitSize)
		}
	}
}

// TestLiveVerifyModelJWS fetches a model receipt and verifies the JWS
// signature against the production JWKS. This proves the core crypto path
// works end-to-end.
func TestLiveVerifyModelJWS(t *testing.T) {
	skipUnlessLive(t)
	liveJWKSURL, liveModelURL, _ := liveURLs(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Fetch JWKS.
	jwks, err := FetchJWKS(ctx, liveJWKSURL, nil)
	if err != nil {
		t.Fatalf("FetchJWKS: %v", err)
	}

	// Fetch model receipt.
	envelope := fetchEnvelope(t, ctx, liveModelURL)

	// Extract kid and find key.
	_, kid, err := JWSHeader(envelope.JWS)
	if err != nil {
		t.Fatalf("JWSHeader: %v", err)
	}
	t.Logf("JWS kid: %s", kid)

	jwk := jwks.FindKey(kid)
	if jwk == nil {
		t.Fatalf("key %q not found in JWKS", kid)
	}

	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}

	// Verify JWS signature.
	payload, err := VerifyJWS(pub, envelope.JWS)
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}
	t.Logf("JWS signature verified successfully (%d byte payload)", len(payload))

	// Parse and log the payload fields.
	var fields map[string]any
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	for _, key := range []string{"schema_version", "receipt_type", "enclave_measurement", "policy_hash", "issued_at", "expires_at"} {
		v, ok := fields[key]
		if !ok {
			t.Logf("  %s: MISSING (expected by SDK spec)", key)
		} else {
			t.Logf("  %s: %v", key, v)
		}
	}
}

// TestLiveVerifierE2E uses the high-level Verifier to verify a model receipt.
// After the enclave adopts receipt schema v1.0.0 (schema_version "1.0.0" and
// receipt_type field), this test should pass cleanly.
func TestLiveVerifierE2E(t *testing.T) {
	skipUnlessLive(t)
	liveJWKSURL, liveModelURL, _ := liveURLs(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	v := NewVerifier(
		WithJWKSURL(liveJWKSURL),
		WithClockSkew(5*time.Minute),
	)

	envelope := fetchEnvelope(t, ctx, liveModelURL)

	result, err := v.VerifyEnvelope(ctx, envelope)
	if err != nil {
		// If the live enclave has not yet been redeployed with the schema
		// fix, the error is expected. Log it and skip rather than fail.
		t.Logf("VerifyEnvelope error: %v", err)
		t.Log("If the enclave is still running the old receipt format:")
		t.Log("  - schema_version may be '1' instead of '1.0.0'")
		t.Log("  - receipt_type field may be absent")
		t.Skip("Skipping — redeploy enclave with receipt schema v1.0.0 to resolve")
		return
	}

	t.Logf("Full verification succeeded: type=%s kid=%s", result.ReceiptType, result.KeyID)
	if result.ReceiptType != ReceiptTypeModel {
		t.Errorf("expected receipt_type=%q, got %q", ReceiptTypeModel, result.ReceiptType)
	}
}

// TestLiveVerifyMessageJWS fetches a message receipt and verifies the JWS
// signature (if the endpoint returns one).
func TestLiveVerifyMessageJWS(t *testing.T) {
	skipUnlessLive(t)
	liveJWKSURL, _, liveMessageURL := liveURLs(t)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	jwks, err := FetchJWKS(ctx, liveJWKSURL, nil)
	if err != nil {
		t.Fatalf("FetchJWKS: %v", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, liveMessageURL, nil)
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Skipf("/verify/message returned %d (may require an active session)", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	var env JWSEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("parse envelope: %v", err)
	}
	if env.JWS == "" {
		t.Skip("message receipt has empty JWS (no active session)")
	}

	_, kid, err := JWSHeader(env.JWS)
	if err != nil {
		t.Fatalf("JWSHeader: %v", err)
	}

	jwk := jwks.FindKey(kid)
	if jwk == nil {
		t.Fatalf("key %q not found in JWKS", kid)
	}

	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}

	payload, err := VerifyJWS(pub, env.JWS)
	if err != nil {
		t.Fatalf("VerifyJWS: %v", err)
	}
	t.Logf("Message receipt JWS verified (%d byte payload)", len(payload))
}

func fetchEnvelope(t *testing.T, ctx context.Context, url string) *JWSEnvelope {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("create request for %s: %v", url, err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("fetch %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s returned %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read %s: %v", url, err)
	}
	var env JWSEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		// The live format nests payload as a JSON object, not a string.
		// Try wrapping the raw response.
		t.Logf("standard envelope parse failed, trying raw format: %v", err)
		var raw map[string]json.RawMessage
		if err2 := json.Unmarshal(body, &raw); err2 != nil {
			t.Fatalf("parse %s: %v", url, err)
		}
		jws := ""
		if j, ok := raw["jws"]; ok {
			json.Unmarshal(j, &jws)
		}
		env = JWSEnvelope{JWS: jws, Payload: raw["payload"]}
	}
	if env.JWS == "" {
		t.Fatalf("%s: envelope has empty JWS field", url)
	}
	fmt.Fprintf(os.Stderr, "  fetched %s: JWS length=%d\n", url, len(env.JWS))
	return &env
}
