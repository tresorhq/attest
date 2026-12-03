package attest_test

// Cross-SDK conformance test: load the byte-identical fixtures committed
// at repo-root /conformance/fixtures/v1 and verify them with the Go SDK.
// The Python and TypeScript SDKs run an analogous test on the same
// bytes; if any of the three diverges from the spec §9.2 algorithm its
// conformance test will fail.

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tresorhq/attest/go/attest"
)

func conformanceDir(t *testing.T) string {
	t.Helper()
	// The test runs from go/attest; go up two and into conformance/.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	candidate := filepath.Join(wd, "..", "..", "conformance", "fixtures", "v1")
	if _, err := os.Stat(candidate); err != nil {
		t.Skipf("conformance fixtures not present at %s: %v", candidate, err)
	}
	return candidate
}

func TestConformance_V1(t *testing.T) {
	cases := []struct {
		name string
		dir  string
	}{
		{name: "v1", dir: "v1"},
		{name: "v1.delegated", dir: "v1.delegated"},
		{name: "v1.sigtransform", dir: "v1.sigtransform"},
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(wd, "..", "..", "conformance", "fixtures", tc.dir)
			if _, err := os.Stat(dir); err != nil {
				t.Skipf("conformance fixtures not present at %s: %v", dir, err)
			}
			runConformance(t, dir)
		})
	}
}

func runConformance(t *testing.T, dir string) {
	t.Helper()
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

	var env attest.Envelope
	if err := json.Unmarshal(envBytes, &env); err != nil {
		t.Fatalf("parse envelope: %v", err)
	}

	got, err := attest.Verify(attest.Inputs{
		Envelope:          env,
		BundleJWS:         string(bundleJWS),
		ReleaseRootPubKey: pub,
		LiveTLSSPKI:       liveSPKI,
		Now:               now,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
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

func parseEd25519PubPEM(t *testing.T, b []byte) ed25519.PublicKey {
	t.Helper()
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("no PEM block in release-root pub key")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		t.Fatalf("parse PKIX: %v", err)
	}
	ed, ok := pub.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("release root key is not Ed25519: %T", pub)
	}
	return ed
}

var _ = errors.Is // kept for future negative-conformance cases
