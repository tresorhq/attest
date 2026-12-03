package receipts

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tresorhq/attest/go/attest"
)

// CheckStatus is the outcome of one verification step.
type CheckStatus string

const (
	// CheckPassed means the step ran and held.
	CheckPassed CheckStatus = "pass"
	// CheckFailed means the step ran and did not hold.
	CheckFailed CheckStatus = "fail"
	// CheckSkipped means the receipt does not carry what the step needs, so
	// nothing was verified. Strict mode treats it as a failure.
	CheckSkipped CheckStatus = "skipped"
)

// Check names. A hop prefix ("router ") is added for checks that concern a
// hop other than the one that signed the receipt.
const (
	CheckSignature            = "signature"
	CheckSigningKey           = "signing key"
	CheckPayload              = "payload"
	CheckTrustBundle          = "trust bundle"
	CheckWorkloadManifest     = "workload manifest"
	CheckMeasurement          = "measurement"
	CheckAttestation          = "attestation"
	CheckInferenceAttestation = "inference attestation"
	CheckProcessingSteps      = "processing steps"
	CheckRouterReceipt        = "router receipt"
)

// Check is one verification step and its outcome.
type Check struct {
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	Detail string      `json:"detail"`
}

// CheckError is returned when a check failed, or in strict mode when a check
// could not be performed.
type CheckError struct {
	Check Check
}

func (e *CheckError) Error() string {
	if e.Check.Status == CheckSkipped {
		return fmt.Sprintf("receipts: %s not verified: %s", e.Check.Name, e.Check.Detail)
	}
	return fmt.Sprintf("receipts: %s: %s", e.Check.Name, e.Check.Detail)
}

// ErrNoVerificationKey is returned when neither a JWKS nor the receipt's
// trust bundle provides the key that signed the receipt.
var ErrNoVerificationKey = errors.New("receipts: no key to verify the signature with: configure a JWKS, or use a receipt whose trust bundle lists the signing key")

// WithReleaseRoot sets the release-root key that embedded trust bundles are
// verified against. The default is the key built into the attest SDK.
func WithReleaseRoot(pub ed25519.PublicKey) Option {
	return func(v *Verifier) { v.releaseRoot = pub }
}

// WithRequireFresh rejects a receipt whose expires_at has passed. Use it when
// a receipt is checked at the moment it is issued. Without it a receipt is
// verified as of its issuance, so a saved receipt stays verifiable.
func WithRequireFresh() Option {
	return func(v *Verifier) { v.opts.RequireFresh = true }
}

// WithStrict makes verification fail when any check could not be performed,
// for example because the receipt carries no measurement or its trust
// bundle lists no receipt keys.
func WithStrict() Option {
	return func(v *Verifier) { v.strict = true }
}

// hop is the release-binding material one workload contributes to a receipt.
type hop struct {
	// prefix is prepended to the check names ("" for the signing workload).
	prefix      string
	bundleJWS   string
	manifestJWS string
	tag         string
	measurement string
	// workload is the workload name the receipt claims for this hop, or ""
	// when the receipt does not state one.
	workload string
	// recordedUnverified is set when the receipt itself records that this
	// hop's attestation did not verify when the receipt was issued.
	recordedUnverified bool
}

func (v *Verifier) releaseRootKey() (ed25519.PublicKey, error) {
	if v.releaseRoot != nil {
		return v.releaseRoot, nil
	}
	return attest.LoadBundledReleaseRoot()
}

func (v *Verifier) clockSkew() time.Duration {
	if v.opts.ClockSkew == 0 {
		return 60 * time.Second
	}
	return v.opts.ClockSkew
}

// checkHop verifies one hop's trust bundle, workload manifest and
// measurement. It returns the verified bundle, or nil.
func (v *Verifier) checkHop(h hop, issuedAt time.Time) (*attest.TrustBundle, []Check) {
	var (
		checks      []Check
		bundleName  = h.prefix + CheckTrustBundle
		manifest    = h.prefix + CheckWorkloadManifest
		measurement = h.prefix + CheckMeasurement
	)
	add := func(name string, status CheckStatus, format string, args ...any) {
		checks = append(checks, Check{Name: name, Status: status, Detail: fmt.Sprintf(format, args...)})
	}

	if h.recordedUnverified {
		add(h.prefix+CheckAttestation, CheckFailed, "the receipt records this hop as not verified when it was issued")
	}

	if h.bundleJWS == "" {
		add(bundleName, CheckSkipped, "receipt embeds no trust bundle")
		add(manifest, CheckSkipped, "no trust bundle to verify the workload manifest against")
		add(measurement, CheckSkipped, "no trust bundle to compare the measurement with")
		return nil, checks
	}

	root, err := v.releaseRootKey()
	if err != nil {
		add(bundleName, CheckFailed, "load release-root key: %v", err)
		return nil, checks
	}
	bundle, err := attest.VerifyTrustBundle(h.bundleJWS, root)
	if err == nil {
		if issuedAt.IsZero() {
			err = errors.New("the receipt states no issuance time to check the bundle's validity against")
		} else {
			err = bundle.ValidAt(issuedAt, v.clockSkew())
		}
	}
	if err == nil && h.workload != "" && bundle.Workload != h.workload {
		err = fmt.Errorf("bundle is for workload %q, receipt claims %q", bundle.Workload, h.workload)
	}
	if err != nil {
		add(bundleName, CheckFailed, "%v", err)
		return nil, checks
	}
	add(bundleName, CheckPassed, "version %d for %q, signed by the release root, valid when the receipt was issued", bundle.Version, bundle.Workload)

	switch {
	case h.manifestJWS == "" || h.tag == "":
		add(manifest, CheckSkipped, "receipt carries no workload manifest")
	default:
		m, err := bundle.VerifyWorkloadManifest(h.manifestJWS, h.tag, root)
		if err != nil {
			add(manifest, CheckFailed, "%v", err)
		} else {
			add(manifest, CheckPassed, "%s %s, image %s, tag allowed by the trust bundle", m.Workload, m.Version, m.ImageDigest)
		}
	}

	switch {
	case h.measurement == "":
		add(measurement, CheckSkipped, "receipt carries no hardware measurement")
	case bundle.AllowsMeasurement(h.measurement):
		add(measurement, CheckPassed, "%s is allowed by the trust bundle", h.measurement)
	default:
		add(measurement, CheckFailed, "%s is not among the trust bundle's allowed hardware measurements", h.measurement)
	}
	return bundle, checks
}

// issuerHop returns the release material of the workload that signed the
// receipt, and the moment the receipt was issued.
func issuerHop(receipt any) (hop, time.Time) {
	switch r := receipt.(type) {
	case *ModelReceipt:
		t, _ := time.Parse(time.RFC3339, r.IssuedAt)
		return hop{bundleJWS: r.TrustBundleJWS, manifestJWS: r.WorkloadIdentityManifestJWS, tag: r.WorkloadIdentityTag, measurement: r.EnclaveMeasurement, workload: r.Workload}, t
	case *MessageReceipt:
		t, _ := time.Parse(time.RFC3339, r.IssuedAt)
		return hop{bundleJWS: r.TrustBundleJWS, manifestJWS: r.WorkloadIdentityManifestJWS, tag: r.WorkloadIdentityTag, measurement: r.EnclaveMeasurement, workload: r.Workload}, t
	case *RouterReceipt:
		var t time.Time
		if r.IAT != 0 {
			t = time.Unix(r.IAT, 0).UTC()
		}
		if r.RouterAttestation == nil {
			return hop{}, t
		}
		return attestationHop("", r.RouterAttestation), t
	case *RouterAttestationReceipt:
		var t time.Time
		if r.IAT != 0 {
			t = time.Unix(r.IAT, 0).UTC()
		}
		if r.RouterAttestation == nil {
			return hop{}, t
		}
		return attestationHop("", r.RouterAttestation), t
	}
	return hop{}, time.Time{}
}

func attestationHop(prefix string, a *AttestationInfo) hop {
	return hop{prefix: prefix, bundleJWS: a.TrustBundleJWS, manifestJWS: a.WorkloadIdentityManifestJWS, tag: a.WorkloadIdentityTag, measurement: a.Measurement, recordedUnverified: !a.Verified}
}

// bundleReceiptKeys returns the receipt keys a verified bundle lists.
func bundleReceiptKeys(bundle *attest.TrustBundle) *JWKS {
	if bundle == nil || bundle.ReceiptJWKS == nil {
		return &JWKS{}
	}
	raw, err := json.Marshal(bundle.ReceiptJWKS)
	if err != nil {
		return &JWKS{}
	}
	var keys JWKS
	if err := json.Unmarshal(raw, &keys); err != nil {
		return &JWKS{}
	}
	return &keys
}

// signingKeyCheck reports whether the key that verified the signature is
// one the release-signed trust bundle lists.
func signingKeyCheck(bundle *attest.TrustBundle, kid string, pub *ecdsa.PublicKey) Check {
	c := Check{Name: CheckSigningKey}
	if bundle == nil {
		c.Status, c.Detail = CheckSkipped, "no verified trust bundle to look the key up in"
		return c
	}
	keys := bundleReceiptKeys(bundle)
	if len(keys.Keys) == 0 {
		c.Status, c.Detail = CheckSkipped, fmt.Sprintf("trust bundle version %d lists no receipt keys", bundle.Version)
		return c
	}
	listed := keys.FindKey(kid)
	if listed == nil {
		c.Status, c.Detail = CheckFailed, fmt.Sprintf("key %q is not among the receipt keys of trust bundle version %d", kid, bundle.Version)
		return c
	}
	listedPub, err := listed.PublicKey()
	if err != nil || !listedPub.Equal(pub) {
		c.Status, c.Detail = CheckFailed, fmt.Sprintf("key %q differs from the key of that name in trust bundle version %d", kid, bundle.Version)
		return c
	}
	c.Status, c.Detail = CheckPassed, fmt.Sprintf("%q is listed in trust bundle version %d", kid, bundle.Version)
	return c
}

// inferenceCheck reports the upstream attestation outcome the receipt froze.
func inferenceCheck(receipt any) Check {
	c := Check{Name: CheckInferenceAttestation, Status: CheckSkipped, Detail: "receipt carries no inference attestation"}
	var (
		present  bool
		verified bool
		provider string
	)
	switch r := receipt.(type) {
	case *RouterReceipt:
		if a := r.InferenceAttestation; a != nil {
			present, verified, provider = true, a.Verified, a.Provider
		}
	case *ModelReceipt:
		present, verified, provider = looseAttestation(r.ProviderAttestation, r.SelectedModel.Provider)
	case *MessageReceipt:
		present, verified, provider = looseAttestation(r.ProviderAttestation, r.Model.Provider)
	}
	if !present {
		return c
	}
	if provider == "" {
		provider = "provider"
	}
	if verified {
		c.Status, c.Detail = CheckPassed, fmt.Sprintf("%s was verified when the receipt was issued", provider)
	} else {
		c.Status, c.Detail = CheckFailed, fmt.Sprintf("%s was not verified when the receipt was issued", provider)
	}
	return c
}

func looseAttestation(v any, fallbackProvider string) (present, verified bool, provider string) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return false, false, ""
	}
	verified, _ = m["verified"].(bool)
	provider, _ = m["provider"].(string)
	if provider == "" {
		provider = fallbackProvider
	}
	return true, verified, provider
}

// timestampNote describes when the receipt was issued and, for receipts that
// carry expires_at, whether the attestation they relied on is still fresh.
func timestampNote(receipt any, now time.Time) string {
	if now.IsZero() {
		now = time.Now()
	}
	var issuedAt, expiresAt string
	switch r := receipt.(type) {
	case *ModelReceipt:
		issuedAt, expiresAt = r.IssuedAt, r.ExpiresAt
	case *MessageReceipt:
		issuedAt, expiresAt = r.IssuedAt, r.ExpiresAt
	case *RouterReceipt:
		return "issued " + time.Unix(r.IAT, 0).UTC().Format(time.RFC3339)
	case *RouterAttestationReceipt:
		return "issued " + time.Unix(r.IAT, 0).UTC().Format(time.RFC3339) + "; this is the router's sample receipt, not evidence about a request"
	}
	note := "issued " + issuedAt
	if t, err := time.Parse(time.RFC3339, expiresAt); err == nil {
		if t.Before(now) {
			note += fmt.Sprintf(", verified as of issuance (its attestation freshness window ended %s)", expiresAt)
		} else {
			note += ", attestation fresh until " + expiresAt
		}
	}
	return note
}

// consistencyErrors checks claims that the receipt states twice.
func consistencyErrors(receipt any, kid, envelopeID string) []ValidationError {
	var (
		attestation any
		measurement string
		policyHash  string
	)
	switch r := receipt.(type) {
	case *RouterAttestationReceipt:
		if s := r.ReceiptSignature; s != nil && s.Kid != "" && s.Kid != kid {
			return []ValidationError{{Field: "receipt_signature.kid", Message: fmt.Sprintf("%q differs from the key %q that signed the receipt", s.Kid, kid)}}
		}
		return nil
	case *RouterReceipt:
		var errs []ValidationError
		if envelopeID != "" && r.JTI != envelopeID {
			errs = append(errs, ValidationError{Field: "jti", Message: fmt.Sprintf("%q differs from the receipt id %q it was returned under", r.JTI, envelopeID)})
		}
		if s := r.ReceiptSignature; s != nil && s.Kid != "" && s.Kid != kid {
			errs = append(errs, ValidationError{Field: "receipt_signature.kid", Message: fmt.Sprintf("%q differs from the key %q that signed the receipt", s.Kid, kid)})
		}
		return errs
	case *ModelReceipt:
		attestation, measurement, policyHash = r.TresorAttestation, r.EnclaveMeasurement, r.PolicyHash
	case *MessageReceipt:
		attestation, measurement, policyHash = r.TresorAttestation, r.EnclaveMeasurement, r.PolicyHash
	default:
		return nil
	}
	m, ok := attestation.(map[string]any)
	if !ok {
		return nil
	}
	var errs []ValidationError
	if got, _ := m["measurement"].(string); got != "" && !strings.EqualFold(got, measurement) {
		errs = append(errs, ValidationError{Field: "tresor_attestation.measurement", Message: fmt.Sprintf("%q differs from enclave_measurement %q", got, measurement)})
	}
	if got, _ := m["policy_hash"].(string); got != "" && !strings.EqualFold(got, policyHash) {
		errs = append(errs, ValidationError{Field: "tresor_attestation.policy_hash", Message: fmt.Sprintf("%q differs from policy_hash %q", got, policyHash)})
	}
	return errs
}

// messageChecks covers what only message receipts carry: the router hop,
// the per-step outcomes, and an embedded router receipt.
func (v *Verifier) messageChecks(ctx context.Context, r *MessageReceipt, issuedAt time.Time) []Check {
	var checks []Check
	switch {
	case r.RouterAttestation != nil:
		// This block is the issuing workload's record of the router hop: the
		// router did not sign it. The checks prove which router build was
		// recorded, and that the build is release-approved.
		_, hopChecks := v.checkHop(attestationHop("router ", r.RouterAttestation), issuedAt)
		for i := range hopChecks {
			if hopChecks[i].Status == CheckPassed {
				hopChecks[i].Detail += " (router hop as recorded by the receipt's signer)"
			}
		}
		checks = append(checks, hopChecks...)
	case r.RouterReceipt == "":
		// Neither source of router evidence: report the hop as unverified
		// so strict mode can reject the receipt.
		_, hopChecks := v.checkHop(hop{prefix: "router "}, issuedAt)
		checks = append(checks, hopChecks...)
	}

	var unverified []string
	for _, step := range r.ProcessingSteps {
		if !step.Verified {
			unverified = append(unverified, step.Role)
		}
	}
	switch {
	case len(r.ProcessingSteps) == 0:
		checks = append(checks, Check{Name: CheckProcessingSteps, Status: CheckSkipped, Detail: "receipt lists no processing steps"})
	case len(unverified) > 0:
		checks = append(checks, Check{Name: CheckProcessingSteps, Status: CheckFailed, Detail: fmt.Sprintf("not verified: %s", strings.Join(unverified, ", "))})
	default:
		checks = append(checks, Check{Name: CheckProcessingSteps, Status: CheckPassed, Detail: fmt.Sprintf("all %d steps were verified when the receipt was issued", len(r.ProcessingSteps))})
	}

	if r.RouterReceipt != "" {
		checks = append(checks, v.embeddedRouterReceiptCheck(ctx, r.RouterReceipt, r.RouterReceiptID))
	}
	return checks
}

// embeddedRouterReceiptCheck verifies a router receipt carried inside a
// message receipt. Only the embedded receipt's own trust bundle can supply
// its key: the configured JWKS belongs to the outer receipt's signer.
func (v *Verifier) embeddedRouterReceiptCheck(ctx context.Context, jws, expectedID string) Check {
	c := Check{Name: CheckRouterReceipt, Status: CheckFailed}

	// Only a router receipt is accepted here. Checking the type before
	// verifying also means verification never nests further: a router
	// receipt cannot embed another receipt.
	payload, err := unverifiedPayload(jws)
	if err != nil {
		c.Detail = err.Error()
		return c
	}
	parsed, err := ParseReceipt(payload)
	if err != nil {
		c.Detail = err.Error()
		return c
	}
	router, ok := parsed.(*RouterReceipt)
	if !ok {
		c.Detail = "the embedded receipt is not a router receipt"
		return c
	}
	if expectedID != "" && router.JTI != expectedID {
		c.Detail = fmt.Sprintf("embedded receipt %q is not the router receipt %q this receipt refers to", router.JTI, expectedID)
		return c
	}

	inner := &Verifier{
		httpClient:  v.httpClient,
		opts:        ValidateOptions{ClockSkew: v.opts.ClockSkew, Now: v.opts.Now},
		releaseRoot: v.releaseRoot,
		strict:      v.strict,
	}
	result, err := inner.VerifyEnvelope(ctx, &JWSEnvelope{JWS: jws})
	switch {
	case errors.Is(err, ErrNoVerificationKey):
		c.Status, c.Detail = CheckSkipped, "its trust bundle does not list the key that signed it"
	case err != nil:
		c.Detail = err.Error()
	case countStatus(result.Checks, CheckSkipped) > 0:
		// The embedded receipt may be the only router evidence, so checks
		// it could not perform must stay visible on the outer receipt.
		var skipped []string
		for _, inner := range result.Checks {
			if inner.Status == CheckSkipped {
				skipped = append(skipped, inner.Name)
			}
		}
		c.Status, c.Detail = CheckSkipped, fmt.Sprintf("%q is validly signed by %q, but these checks could not be performed on it: %s", router.JTI, result.KeyID, strings.Join(skipped, ", "))
	default:
		c.Status, c.Detail = CheckPassed, fmt.Sprintf("%q signed by %q, %d checks passed", router.JTI, result.KeyID, countStatus(result.Checks, CheckPassed))
	}
	return c
}

func countStatus(checks []Check, status CheckStatus) int {
	n := 0
	for _, c := range checks {
		if c.Status == status {
			n++
		}
	}
	return n
}

// unverifiedPayload decodes the payload of a compact JWS without checking
// the signature. It is used only to find the embedded trust bundle, which
// is verified on its own against the release root.
func unverifiedPayload(jws string) ([]byte, error) {
	parts := strings.SplitN(jws, ".", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("receipts: invalid JWS: expected 3 parts, got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("receipts: decode payload: %w", err)
	}
	return payload, nil
}
