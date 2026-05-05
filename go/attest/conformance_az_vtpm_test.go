package attest_test

// Cross-SDK conformance test for the `tresor.attestation/v1.az-snp-vtpm`
// schema. Loads the byte-identical fixtures committed at repo-root
// /conformance/fixtures/v1.az-snp-vtpm and verifies them with the Go SDK.
// SKIPS cleanly if the fixture has not yet been captured.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tresorhq/attest/go/attest"
)

func conformanceDirAzVTPM(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	candidate := filepath.Join(wd, "..", "..", "conformance", "fixtures", "v1.az-snp-vtpm")
	// Skip if the directory is missing OR contains only the README placeholder.
	for _, f := range []string{"envelope.json", "bundle.jws", "release-root.pub.pem", "live_tls_spki.bin", "expected.json"} {
		if _, err := os.Stat(filepath.Join(candidate, f)); err != nil {
			t.Skipf("v1.az-snp-vtpm conformance fixture not captured yet (%s missing): see %s/README.md", f, candidate)
		}
	}
	return candidate
}

func TestConformance_V1_AzVTPM(t *testing.T) {
	dir := conformanceDirAzVTPM(t)

	envBytes, err := os.ReadFile(filepath.Join(dir, "envelope.json"))
	if err != nil {
		t.Fatalf("read envelope: %v", err)
	}
	bundleJWS, err := os.ReadFile(filepath.Join(dir, "bundle.jws"))
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "release-root.pub.pem"))
	if err != nil {
		t.Fatalf("read release root: %v", err)
	}
	liveSPKI, err := os.ReadFile(filepath.Join(dir, "live_tls_spki.bin"))
	if err != nil {
		t.Fatalf("read live spki: %v", err)
	}
	expBytes, err := os.ReadFile(filepath.Join(dir, "expected.json"))
	if err != nil {
		t.Fatalf("read expected: %v", err)
	}

	pub := parseEd25519PubPEM(t, rootPEM)

	var expected struct {
		Now                      string `json:"now"`
		TLSSPKISha256            string `json:"tls_spki_sha256"`
		Measurement              string `json:"measurement"`
		WorkloadIdentityTag      string `json:"workload_identity_tag"`
		BundleVersion            int    `json:"bundle_version"`
		BundleValidUntil         string `json:"bundle_valid_until"`
		WorkloadManifestVersion  string `json:"workload_manifest_version"`
		WorkloadManifestWorkload string `json:"workload_manifest_workload"`
	}
	if err := json.Unmarshal(expBytes, &expected); err != nil {
		t.Fatalf("parse expected: %v", err)
	}
	now, err := time.Parse(time.RFC3339, expected.Now)
	if err != nil {
		t.Fatalf("parse expected.now: %v", err)
	}

	var env attest.EnvelopeAzVTPM
	if err := json.Unmarshal(envBytes, &env); err != nil {
		t.Fatalf("parse envelope: %v", err)
	}

	got, err := attest.VerifyAzVTPM(attest.InputsAzVTPM{
		Envelope:          env,
		BundleJWS:         string(bundleJWS),
		ReleaseRootPubKey: pub,
		LiveTLSSPKI:       liveSPKI,
		Now:               now,
	})
	if err != nil {
		t.Fatalf("VerifyAzVTPM: %v", err)
	}
	if got.TLSSPKISha256 != expected.TLSSPKISha256 {
		t.Errorf("tls_spki_sha256 = %q want %q", got.TLSSPKISha256, expected.TLSSPKISha256)
	}
	if got.Measurement != expected.Measurement {
		t.Errorf("measurement = %q want %q", got.Measurement, expected.Measurement)
	}
	if got.WorkloadIdentityTag != expected.WorkloadIdentityTag {
		t.Errorf("workload_identity_tag = %q want %q", got.WorkloadIdentityTag, expected.WorkloadIdentityTag)
	}
	if got.BundleVersion != expected.BundleVersion {
		t.Errorf("bundle_version = %d want %d", got.BundleVersion, expected.BundleVersion)
	}
	if got.WorkloadManifest.Version != expected.WorkloadManifestVersion {
		t.Errorf("manifest.version = %q want %q", got.WorkloadManifest.Version, expected.WorkloadManifestVersion)
	}
	if got.WorkloadManifest.Workload != expected.WorkloadManifestWorkload {
		t.Errorf("manifest.workload = %q want %q", got.WorkloadManifest.Workload, expected.WorkloadManifestWorkload)
	}
}
