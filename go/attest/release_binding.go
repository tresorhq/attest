package attest

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

// ErrBundleNotYetValid is returned when a trust bundle is checked against a
// moment before its issued_at.
var ErrBundleNotYetValid = errors.New("attest: trust bundle not yet valid")

// VerifyTrustBundle verifies a compact trust bundle JWS under the
// release-root key and returns its payload.
//
// It checks the signature and the schema only. A bundle that is embedded in
// a receipt has to be valid when the receipt was issued, not now, so the
// validity window is checked separately with TrustBundle.ValidAt.
func VerifyTrustBundle(bundleJWS string, releaseRoot ed25519.PublicKey) (*TrustBundle, error) {
	bundle, err := verifyBundleJWS(bundleJWS, releaseRoot)
	if err != nil {
		return nil, err
	}
	if bundle.Schema != TrustBundleSchemaV1 {
		return nil, fmt.Errorf("%w: bundle schema=%q want=%q", ErrSchemaMismatch, bundle.Schema, TrustBundleSchemaV1)
	}
	return bundle, nil
}

// ValidAt reports whether t falls inside the bundle's validity window,
// allowing skew on either side.
func (b *TrustBundle) ValidAt(t time.Time, skew time.Duration) error {
	issuedAt, err := time.Parse(time.RFC3339, b.IssuedAt)
	if err != nil {
		return fmt.Errorf("%w: bad issued_at: %v", ErrBundleNotYetValid, err)
	}
	validUntil, err := time.Parse(time.RFC3339, b.ValidUntil)
	if err != nil {
		return fmt.Errorf("%w: bad valid_until: %v", ErrBundleExpired, err)
	}
	if t.Before(issuedAt.Add(-skew)) {
		return fmt.Errorf("%w: issued_at=%s at=%s", ErrBundleNotYetValid, b.IssuedAt, t.UTC().Format(time.RFC3339))
	}
	if t.After(validUntil.Add(skew)) {
		return fmt.Errorf("%w: valid_until=%s at=%s", ErrBundleExpired, b.ValidUntil, t.UTC().Format(time.RFC3339))
	}
	return nil
}

// VerifyWorkloadManifest verifies a workload-identity manifest JWS against
// this bundle: the signature under the bundle's delegated manifest key (or
// the release root for bundles without one), SHA-256(manifestJWS) == tag,
// the manifest's workload matching the bundle's, and the tag being in the
// bundle's allowlist.
//
// The bundle must come from VerifyTrustBundle, otherwise the delegated key
// is not anchored in the release root.
func (b *TrustBundle) VerifyWorkloadManifest(manifestJWS, tag string, releaseRoot ed25519.PublicKey) (WorkloadManifest, error) {
	key, err := workloadManifestVerificationKey(b, releaseRoot)
	if err != nil {
		return WorkloadManifest{}, err
	}
	manifest, err := verifyWorkloadIdentityManifest(manifestJWS, tag, b.Workload, key)
	if err != nil {
		return WorkloadManifest{}, err
	}
	if !containsFold(b.AllowedWorkloadIdentityTags, tag) {
		return WorkloadManifest{}, fmt.Errorf("%w: tag=%s", ErrIdentityTagNotAllowed, tag)
	}
	return manifest, nil
}

// AllowsMeasurement reports whether a hex launch measurement is in the
// bundle's hardware allowlist.
func (b *TrustBundle) AllowsMeasurement(measurementHex string) bool {
	return measurementHex != "" && containsFold(b.AllowedHWMeasurements, measurementHex)
}
