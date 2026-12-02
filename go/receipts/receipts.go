// Package receipts provides a Go SDK for verifying Tresor enclave receipts.
//
// The package is intentionally dependency-free (stdlib only) so it can be
// embedded in any Go project without pulling transitive dependencies.
//
// Quick start:
//
//	v := receipts.NewVerifier(receipts.WithJWKSURL("https://enclave.example/verify/jwks.json"))
//	result, err := v.Verify(ctx, envelopeBytes)
//	if err != nil { /* signature or field validation failed */ }
//	fmt.Println(result.ReceiptType, result.Receipt)
package receipts

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SchemaVersion is the schema version this package writes in its own
// fixtures. Verification accepts every 1.x.y version: minor and patch
// releases only add fields.
const SchemaVersion = "1.0.0"

func supportedSchemaVersion(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 || parts[0] != "1" {
		return false
	}
	for _, part := range parts[1:] {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

// Receipt type discriminators.
const (
	ReceiptTypeModel   = "model"
	ReceiptTypeMessage = "message"
)

// ---------------------------------------------------------------------------
// Types — mirror the JSON Schema in receipts/spec/receipt-schema.json
// ---------------------------------------------------------------------------

// ModelInfo identifies the AI model used for a request.
type ModelInfo struct {
	Provider  string `json:"provider"`
	ModelID   string `json:"model_id"`
	ModelHash string `json:"model_hash,omitempty"`
}

// ModelReceipt proves which model was selected and that it matches the
// attestation policy.
type ModelReceipt struct {
	SchemaVersion       string    `json:"schema_version"`
	ReceiptType         string    `json:"receipt_type"`
	EnclaveMeasurement  string    `json:"enclave_measurement"`
	PolicyHash          string    `json:"policy_hash"`
	PolicyVersion       string    `json:"policy_version,omitempty"`
	SelectedModel       ModelInfo `json:"selected_model"`
	ProviderAttestation any       `json:"provider_attestation,omitempty"`
	Nonce               string    `json:"nonce,omitempty"`
	IssuedAt            string    `json:"issued_at"`
	ExpiresAt           string    `json:"expires_at"`
}

// MessageReceipt proves the request/response digests for a specific exchange.
type MessageReceipt struct {
	SchemaVersion       string    `json:"schema_version"`
	ReceiptType         string    `json:"receipt_type"`
	EnclaveMeasurement  string    `json:"enclave_measurement"`
	PolicyHash          string    `json:"policy_hash"`
	PolicyVersion       string    `json:"policy_version,omitempty"`
	Model               ModelInfo `json:"model"`
	RequestDigest       string    `json:"request_digest"`
	ResponseDigest      string    `json:"response_digest"`
	ChatID              string    `json:"chat_id,omitempty"`
	ProviderAttestation any       `json:"provider_attestation,omitempty"`
	Nonce               string    `json:"nonce,omitempty"`
	IssuedAt            string    `json:"issued_at"`
	ExpiresAt           string    `json:"expires_at"`
}

// RouterReceipt is the signed payload currently returned by the inference API
// receipt endpoint. It predates the public receipt schema but carries the
// request/response integrity claims needed for verification.
type RouterReceipt struct {
	JTI                  string           `json:"jti"`
	IAT                  int64            `json:"iat"`
	ReceiptSignature     *SignatureInfo   `json:"receipt_signature,omitempty"`
	RoutedModel          string           `json:"routed_model"`
	Modality             string           `json:"modality,omitempty"`
	BillingUnit          string           `json:"billing_unit,omitempty"`
	AudioSeconds         float64          `json:"audio_seconds,omitempty"`
	PromptTokens         int              `json:"prompt_tokens"`
	CompletionTokens     int              `json:"completion_tokens"`
	RequestDigest        string           `json:"request_digest"`
	ResponseDigest       string           `json:"response_digest"`
	DigestVersion        int              `json:"digest_version"`
	Failover             bool             `json:"failover"`
	RouterAttestation    *AttestationInfo `json:"router_attestation,omitempty"`
	InferenceAttestation *AttestationInfo `json:"inference_attestation,omitempty"`
	// ProviderAttestation is a legacy alias preserved so older router receipts
	// still decode. New receipts should populate inference_attestation instead.
	ProviderAttestation *AttestationInfo `json:"provider_attestation,omitempty"`
}

// SignatureInfo captures issuance-time signature state embedded in router
// receipts for later audits.
type SignatureInfo struct {
	Verified         bool   `json:"verified,omitempty"`
	VerificationMode string `json:"verification_mode,omitempty"`
	VerifiedAt       int64  `json:"verified_at,omitempty"`
	Kid              string `json:"kid,omitempty"`
	Alg              string `json:"alg,omitempty"`
}

// AttestationInfo describes the attested environment captured in router
// receipts.
type AttestationInfo struct {
	Provider                    string         `json:"provider,omitempty"`
	TEE                         string         `json:"tee"`
	Measurement                 string         `json:"measurement,omitempty"`
	WorkloadIdentityTag         string         `json:"workload_identity_tag,omitempty"`
	WorkloadIdentityManifestJWS string         `json:"workload_identity_manifest_jws,omitempty"`
	TrustBundleURL              string         `json:"trust_bundle_url,omitempty"`
	TrustBundleJWS              string         `json:"trust_bundle_jws,omitempty"`
	Verified                    bool           `json:"verified,omitempty"`
	VerificationMode            string         `json:"verification_mode,omitempty"`
	VerifiedAt                  int64          `json:"verified_at,omitempty"`
	AttestationStrength         string         `json:"attestation_strength,omitempty"`
	EvidenceSummary             map[string]any `json:"evidence_summary,omitempty"`
	MessageAttestation          map[string]any `json:"message_attestation,omitempty"`
	EvidenceRaw                 any            `json:"evidence_raw,omitempty"`
}

// JWSEnvelope is the wire format returned by the enclave's /verify/* endpoints.
type JWSEnvelope struct {
	JWS     string          `json:"jws"`
	Payload json.RawMessage `json:"payload"`
}

// JWK is an EC P-256 JSON Web Key.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid"`
}

// JWKS is a JSON Web Key Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// ---------------------------------------------------------------------------
// JWK to ecdsa.PublicKey
// ---------------------------------------------------------------------------

// PublicKey converts a JWK to an *ecdsa.PublicKey. Returns an error if the
// key type is not EC P-256 or the coordinates are invalid.
func (k *JWK) PublicKey() (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" {
		return nil, fmt.Errorf("receipts: unsupported key type %q (expected EC)", k.Kty)
	}
	if k.Crv != "P-256" {
		return nil, fmt.Errorf("receipts: unsupported curve %q (expected P-256)", k.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("receipts: decode x: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, fmt.Errorf("receipts: decode y: %w", err)
	}
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, fmt.Errorf("receipts: point is not on P-256 curve")
	}
	return pub, nil
}

// FindKey returns the JWK with the given kid, or nil if not found.
func (s *JWKS) FindKey(kid string) *JWK {
	for i := range s.Keys {
		if s.Keys[i].Kid == kid {
			return &s.Keys[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// JWS verification (ES256, compact serialization)
// ---------------------------------------------------------------------------

// VerifyJWS verifies a compact JWS (header.payload.signature) against the
// provided EC P-256 public key. On success it returns the raw payload bytes.
func VerifyJWS(pub *ecdsa.PublicKey, jws string) ([]byte, error) {
	parts := strings.SplitN(jws, ".", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("receipts: invalid JWS: expected 3 parts, got %d", len(parts))
	}

	// Decode and validate header.
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("receipts: decode header: %w", err)
	}
	var hdr struct {
		Alg  string          `json:"alg"`
		Crit json.RawMessage `json:"crit"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("receipts: parse header: %w", err)
	}
	if hdr.Alg != "ES256" {
		return nil, fmt.Errorf("receipts: unsupported algorithm %q (expected ES256)", hdr.Alg)
	}
	// RFC 7515 §4.1.11: no critical extensions are understood here.
	if hdr.Crit != nil {
		return nil, fmt.Errorf("receipts: unsupported critical header parameters %s", hdr.Crit)
	}

	// Verify signature over header.payload.
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("receipts: decode signature: %w", err)
	}
	if len(sig) != 64 {
		return nil, fmt.Errorf("receipts: invalid ES256 signature length: %d (expected 64)", len(sig))
	}
	h := sha256.Sum256([]byte(signingInput))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, h[:], r, s) {
		return nil, fmt.Errorf("receipts: signature verification failed")
	}

	// Decode payload.
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("receipts: decode payload: %w", err)
	}
	return payload, nil
}

// JWSHeader returns the decoded header of a compact JWS without verifying the
// signature. Useful for extracting the kid before key lookup.
func JWSHeader(jws string) (alg, kid string, err error) {
	dot := strings.IndexByte(jws, '.')
	if dot < 0 {
		return "", "", fmt.Errorf("receipts: invalid JWS: no dot separator")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(jws[:dot])
	if err != nil {
		return "", "", fmt.Errorf("receipts: decode header: %w", err)
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return "", "", fmt.Errorf("receipts: parse header: %w", err)
	}
	return hdr.Alg, hdr.Kid, nil
}

// ---------------------------------------------------------------------------
// JWKS fetching
// ---------------------------------------------------------------------------

// FetchJWKS fetches a JWKS from the given URL using the provided HTTP client.
// If client is nil, http.DefaultClient is used.
func FetchJWKS(ctx context.Context, url string, client *http.Client) (*JWKS, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("receipts: create request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("receipts: fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("receipts: JWKS endpoint returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1 MiB limit
	if err != nil {
		return nil, fmt.Errorf("receipts: read JWKS body: %w", err)
	}
	var jwks JWKS
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("receipts: parse JWKS: %w", err)
	}
	return &jwks, nil
}

// ---------------------------------------------------------------------------
// Receipt parsing
// ---------------------------------------------------------------------------

// ParseReceipt parses raw JSON bytes into a *ModelReceipt, *MessageReceipt, or
// *RouterReceipt compatibility payload. Returns an error if the type is
// unknown or required fields are missing.
func ParseReceipt(data []byte) (any, error) {
	var probe struct {
		ReceiptType string `json:"receipt_type"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("receipts: parse receipt: %w", err)
	}
	switch probe.ReceiptType {
	case ReceiptTypeModel:
		var r ModelReceipt
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, fmt.Errorf("receipts: parse model receipt: %w", err)
		}
		return &r, nil
	case ReceiptTypeMessage:
		var r MessageReceipt
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, fmt.Errorf("receipts: parse message receipt: %w", err)
		}
		return &r, nil
	case "":
		if r, ok, err := parseRouterReceipt(data); err != nil {
			return nil, err
		} else if ok {
			return r, nil
		}
		return nil, fmt.Errorf("receipts: missing receipt_type field")
	default:
		return nil, fmt.Errorf("receipts: unknown receipt_type %q", probe.ReceiptType)
	}
}

func parseRouterReceipt(data []byte) (*RouterReceipt, bool, error) {
	var probe struct {
		RoutedModel    string `json:"routed_model"`
		RequestDigest  string `json:"request_digest"`
		ResponseDigest string `json:"response_digest"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, false, fmt.Errorf("receipts: parse receipt: %w", err)
	}
	if probe.RoutedModel == "" || probe.RequestDigest == "" || probe.ResponseDigest == "" {
		return nil, false, nil
	}

	var r RouterReceipt
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, false, fmt.Errorf("receipts: parse router receipt: %w", err)
	}
	if r.InferenceAttestation == nil && r.ProviderAttestation != nil {
		r.InferenceAttestation = r.ProviderAttestation
	}
	if r.ProviderAttestation == nil && r.InferenceAttestation != nil {
		r.ProviderAttestation = r.InferenceAttestation
	}
	return &r, true, nil
}

// ---------------------------------------------------------------------------
// Receipt validation
// ---------------------------------------------------------------------------

// ValidationError contains details about a receipt validation failure.
type ValidationError struct {
	Field   string // e.g. "expires_at", "enclave_measurement"
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("receipts: validation error on %s: %s", e.Field, e.Message)
}

// ValidateOptions configures receipt field validation.
type ValidateOptions struct {
	// ExpectedMeasurement, if non-empty, is compared against the receipt's
	// enclave_measurement field.
	ExpectedMeasurement string

	// ExpectedPolicyHash, if non-empty, is compared against the receipt's
	// policy_hash field.
	ExpectedPolicyHash string

	// Now overrides the current time for expiry checks (useful for testing).
	// If zero, time.Now() is used.
	Now time.Time

	// ClockSkew is the maximum allowed clock drift for timestamp validation.
	// Defaults to 60 seconds if zero.
	ClockSkew time.Duration
}

// ValidateReceipt checks receipt fields for consistency and freshness.
// The receipt must be a *ModelReceipt, *MessageReceipt, or *RouterReceipt.
func ValidateReceipt(receipt any, opts ValidateOptions) []ValidationError {
	var errs []ValidationError
	add := func(field, msg string) {
		errs = append(errs, ValidationError{Field: field, Message: msg})
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := opts.ClockSkew
	if skew == 0 {
		skew = 60 * time.Second
	}

	// Extract common fields.
	var (
		schemaVersion      string
		receiptType        string
		enclaveMeasurement string
		policyHash         string
		issuedAt           string
		expiresAt          string
		requireMeasurement = true
		requireSchema      = true
		requirePolicyHash  = true
		requireExpiry      = true
	)
	switch r := receipt.(type) {
	case *ModelReceipt:
		schemaVersion = r.SchemaVersion
		receiptType = r.ReceiptType
		enclaveMeasurement = r.EnclaveMeasurement
		policyHash = r.PolicyHash
		issuedAt = r.IssuedAt
		expiresAt = r.ExpiresAt
		if r.SelectedModel.Provider == "" {
			add("selected_model.provider", "required field is empty")
		}
		if r.SelectedModel.ModelID == "" {
			add("selected_model.model_id", "required field is empty")
		}
	case *MessageReceipt:
		schemaVersion = r.SchemaVersion
		receiptType = r.ReceiptType
		enclaveMeasurement = r.EnclaveMeasurement
		policyHash = r.PolicyHash
		issuedAt = r.IssuedAt
		expiresAt = r.ExpiresAt
		if r.Model.Provider == "" {
			add("model.provider", "required field is empty")
		}
		if r.Model.ModelID == "" {
			add("model.model_id", "required field is empty")
		}
		if r.RequestDigest == "" {
			add("request_digest", "required field is empty")
		}
		if r.ResponseDigest == "" {
			add("response_digest", "required field is empty")
		}
	case *RouterReceipt:
		receiptType = ReceiptTypeMessage
		requireMeasurement = false
		requireSchema = false
		requirePolicyHash = false
		requireExpiry = false
		if r.IAT == 0 {
			add("iat", "required field is empty")
		} else {
			issuedAt = time.Unix(r.IAT, 0).UTC().Format(time.RFC3339)
		}
		if r.RoutedModel == "" {
			add("routed_model", "required field is empty")
		}
		if r.RequestDigest == "" {
			add("request_digest", "required field is empty")
		}
		if r.ResponseDigest == "" {
			add("response_digest", "required field is empty")
		}
		if r.RouterAttestation != nil {
			enclaveMeasurement = r.RouterAttestation.Measurement
		}
	default:
		add("receipt", fmt.Sprintf("unsupported type %T", receipt))
		return errs
	}

	// Schema version.
	if schemaVersion == "" {
		if requireSchema {
			add("schema_version", "required field is empty")
		}
	} else if !supportedSchemaVersion(schemaVersion) {
		add("schema_version", fmt.Sprintf("unsupported version %q (expected 1.x.y)", schemaVersion))
	}

	// Receipt type.
	if receiptType != ReceiptTypeModel && receiptType != ReceiptTypeMessage {
		add("receipt_type", fmt.Sprintf("invalid value %q", receiptType))
	}

	// Enclave measurement.
	if enclaveMeasurement == "" {
		if requireMeasurement || opts.ExpectedMeasurement != "" {
			add("enclave_measurement", "required field is empty")
		}
	} else if opts.ExpectedMeasurement != "" && enclaveMeasurement != opts.ExpectedMeasurement {
		add("enclave_measurement", fmt.Sprintf("mismatch: got %q, expected %q", enclaveMeasurement, opts.ExpectedMeasurement))
	}

	// Policy hash.
	if policyHash == "" {
		if requirePolicyHash || opts.ExpectedPolicyHash != "" {
			add("policy_hash", "required field is empty")
		}
	} else if opts.ExpectedPolicyHash != "" && policyHash != opts.ExpectedPolicyHash {
		add("policy_hash", fmt.Sprintf("mismatch: got %q, expected %q", policyHash, opts.ExpectedPolicyHash))
	}

	// Timestamps.
	if issuedAt == "" {
		add("issued_at", "required field is empty")
	} else if t, err := time.Parse(time.RFC3339, issuedAt); err != nil {
		add("issued_at", fmt.Sprintf("invalid RFC 3339: %v", err))
	} else if t.After(now.Add(skew)) {
		add("issued_at", "timestamp is in the future")
	}

	if expiresAt == "" {
		if requireExpiry {
			add("expires_at", "required field is empty")
		}
	} else if t, err := time.Parse(time.RFC3339, expiresAt); err != nil {
		add("expires_at", fmt.Sprintf("invalid RFC 3339: %v", err))
	} else if t.Before(now.Add(-skew)) {
		add("expires_at", "receipt has expired")
	}

	return errs
}

// ---------------------------------------------------------------------------
// Verifier — high-level, JWKS-aware receipt verifier
// ---------------------------------------------------------------------------

// Verifier combines JWKS fetching, JWS verification, and receipt validation
// into a single entry point.
type Verifier struct {
	jwksURL    string
	httpClient *http.Client
	opts       ValidateOptions
	mu         sync.Mutex
	jwks       *JWKS
}

// Option configures a Verifier.
type Option func(*Verifier)

// WithJWKSURL sets the URL from which the Verifier fetches the enclave's JWKS.
func WithJWKSURL(url string) Option {
	return func(v *Verifier) { v.jwksURL = url }
}

// WithHTTPClient sets a custom HTTP client for JWKS fetching.
func WithHTTPClient(c *http.Client) Option {
	return func(v *Verifier) { v.httpClient = c }
}

// WithExpectedMeasurement configures the expected enclave measurement.
func WithExpectedMeasurement(m string) Option {
	return func(v *Verifier) { v.opts.ExpectedMeasurement = m }
}

// WithExpectedPolicyHash configures the expected policy hash.
func WithExpectedPolicyHash(h string) Option {
	return func(v *Verifier) { v.opts.ExpectedPolicyHash = h }
}

// WithClockSkew sets the maximum allowed clock drift.
func WithClockSkew(d time.Duration) Option {
	return func(v *Verifier) { v.opts.ClockSkew = d }
}

// NewVerifier creates a Verifier with the given options.
func NewVerifier(opts ...Option) *Verifier {
	v := &Verifier{
		httpClient: http.DefaultClient,
	}
	for _, o := range opts {
		o(v)
	}
	return v
}

// VerifyResult is returned on successful verification.
type VerifyResult struct {
	// Receipt is the parsed receipt (*ModelReceipt, *MessageReceipt, or
	// *RouterReceipt for inference API compatibility payloads).
	Receipt any
	// ReceiptType is "model" or "message".
	ReceiptType string
	// KeyID is the kid from the JWS header.
	KeyID string
	// RawPayload is the raw JSON bytes of the receipt payload.
	RawPayload []byte
}

// VerifyEnvelope verifies a JWS envelope: fetches JWKS (if configured),
// verifies the JWS signature, parses the receipt, and validates fields.
func (v *Verifier) VerifyEnvelope(ctx context.Context, envelope *JWSEnvelope) (*VerifyResult, error) {
	// 1. Extract kid from JWS header.
	_, kid, err := JWSHeader(envelope.JWS)
	if err != nil {
		return nil, err
	}

	// 2. Get public key.
	pub, err := v.resolveKey(ctx, kid)
	if err != nil {
		return nil, err
	}

	// 3. Verify JWS signature and extract payload.
	payload, err := VerifyJWS(pub, envelope.JWS)
	if err != nil {
		return nil, err
	}

	// 4. Parse receipt.
	receipt, err := ParseReceipt(payload)
	if err != nil {
		return nil, err
	}

	// 5. Validate fields.
	if errs := ValidateReceipt(receipt, v.opts); len(errs) > 0 {
		// Return the first validation error.
		return nil, &errs[0]
	}

	// 6. Determine receipt type.
	rt := ""
	switch receipt.(type) {
	case *ModelReceipt:
		rt = ReceiptTypeModel
	case *MessageReceipt:
		rt = ReceiptTypeMessage
	case *RouterReceipt:
		rt = ReceiptTypeMessage
	}

	return &VerifyResult{
		Receipt:     receipt,
		ReceiptType: rt,
		KeyID:       kid,
		RawPayload:  payload,
	}, nil
}

// VerifyRaw parses a JWSEnvelope from raw JSON bytes and verifies it.
func (v *Verifier) VerifyRaw(ctx context.Context, data []byte) (*VerifyResult, error) {
	var env JWSEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("receipts: parse envelope: %w", err)
	}
	return v.VerifyEnvelope(ctx, &env)
}

// RefreshJWKS forces a re-fetch of the JWKS on the next verification call.
func (v *Verifier) RefreshJWKS() {
	v.mu.Lock()
	v.jwks = nil
	v.mu.Unlock()
}

// SetJWKS manually sets the JWKS (useful for testing or offline verification).
func (v *Verifier) SetJWKS(jwks *JWKS) {
	v.mu.Lock()
	v.jwks = jwks
	v.mu.Unlock()
}

func (v *Verifier) resolveKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	jwks, err := v.getJWKS(ctx)
	if err != nil {
		return nil, err
	}
	jwk := jwks.FindKey(kid)

	if jwk == nil {
		// Maybe JWKS is stale — try one refresh.
		if v.jwksURL != "" {
			v.RefreshJWKS()
			jwks, err = v.getJWKS(ctx)
			if err != nil {
				return nil, err
			}
			jwk = jwks.FindKey(kid)
		}
		if jwk == nil {
			return nil, fmt.Errorf("receipts: key %q not found in JWKS", kid)
		}
	}
	return jwk.PublicKey()
}

func (v *Verifier) getJWKS(ctx context.Context) (*JWKS, error) {
	v.mu.Lock()
	cached := v.jwks
	v.mu.Unlock()
	if cached != nil {
		return cached, nil
	}
	if v.jwksURL == "" {
		return nil, fmt.Errorf("receipts: no JWKS configured (use WithJWKSURL or SetJWKS)")
	}
	// Fetch without holding the lock so a slow request cannot block other
	// callers past their own deadlines.
	jwks, err := FetchJWKS(ctx, v.jwksURL, v.httpClient)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.jwks = jwks
	v.mu.Unlock()
	return jwks, nil
}
