package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/tresorhq/attest/go/attest"
)

// ── attest command ──────────────────────────────────────────────────────
//
// tresor-verify attest --url https://api.example.com
// tresor-verify attest \
//     --url https://api.example.com \
//     --trust-bundle https://trust.example.com/api/router.json \
//     --release-root ./release-root.pub
//
// Without --release-root it uses the release-root key built into the
// attest SDK this binary was compiled with.
//
// Implements the spec §9.2 client-side verifier for attested-API-pinning.
// On success prints the verified tuple and exits 0; on failure prints a
// human-readable reason and exits non-zero.

func cmdAttest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(stderr)

	endpointURL := fs.String("url", "", "API endpoint base URL (e.g. https://api.example.com) (required)")
	bundleURLFlag := fs.String("trust-bundle", "", "Override trust bundle URL (default: from envelope)")
	rootKeyPath := fs.String("release-root", "", "Path to release root Ed25519 public key (raw 32 bytes, hex or PEM); default: the key built into this binary")
	jsonOut := fs.Bool("json", false, "Output verified tuple as JSON")
	timeout := fs.Duration("timeout", 15*time.Second, "HTTP request timeout")

	if ok, exitCode := parseCommandFlags(fs, args); !ok {
		return exitCode
	}
	if *endpointURL == "" {
		fmt.Fprintln(stderr, "error: --url is required")
		fs.PrintDefaults()
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	pub, err := loadReleaseRootKey(*rootKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: load release root: %v\n", err)
		return 1
	}

	// Step 0: fetch /attestation envelope.
	envURL, err := joinURL(*endpointURL, "/attestation")
	if err != nil {
		fmt.Fprintf(stderr, "error: bad --url: %v\n", err)
		return 1
	}
	envBytes, err := loadInput(ctx, envURL)
	if err != nil {
		fmt.Fprintf(stderr, "error: fetch %s: %v\n", envURL, err)
		return 1
	}
	var envelopeMeta struct {
		TrustBundleURL string `json:"trust_bundle_url"`
	}
	if err := json.Unmarshal(envBytes, &envelopeMeta); err != nil {
		fmt.Fprintf(stderr, "error: parse envelope: %v\n", err)
		return 1
	}

	// Step 1: fetch trust bundle JWS.
	bundleURL := *bundleURLFlag
	if bundleURL == "" {
		if envelopeMeta.TrustBundleURL == "" {
			fmt.Fprintln(stderr, "error: no trust_bundle_url in envelope and --trust-bundle not set")
			return 1
		}
		// The envelope is not verified yet, so its trust_bundle_url must not
		// be able to name a local file or stdin.
		if err := requireHTTPURL(envelopeMeta.TrustBundleURL); err != nil {
			fmt.Fprintf(stderr, "error: envelope trust_bundle_url: %v\n", err)
			return 1
		}
		bundleURL = envelopeMeta.TrustBundleURL
	}
	bundleJWS, err := loadInput(ctx, bundleURL)
	if err != nil {
		fmt.Fprintf(stderr, "error: fetch trust bundle: %v\n", err)
		return 1
	}

	// Step 6 prerequisite: live TLS SPKI from the API endpoint.
	liveSPKI, err := liveTLSSPKI(ctx, *endpointURL)
	if err != nil {
		fmt.Fprintf(stderr, "error: live TLS handshake: %v\n", err)
		return 1
	}

	verified, err := attest.VerifyEnvelopeJSON(envBytes, string(bundleJWS), pub, liveSPKI)
	if err != nil {
		fmt.Fprintf(stderr, "FAIL: %v\n", err)
		return 1
	}

	if *jsonOut {
		out := map[string]any{
			"status":                "verified",
			"tls_spki_sha256":       verified.TLSSPKISha256,
			"measurement":           verified.Measurement,
			"workload_identity_tag": verified.WorkloadIdentityTag,
			"bundle_version":        verified.BundleVersion,
			"bundle_valid_until":    verified.BundleValidUntil.Format(time.RFC3339),
			"workload_manifest": map[string]any{
				"workload":      verified.WorkloadManifest.Workload,
				"version":       verified.WorkloadManifest.Version,
				"image_digest":  verified.WorkloadManifest.ImageDigest,
				"binary_digest": verified.WorkloadManifest.BinaryDigest,
			},
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	} else {
		fmt.Fprintln(stdout, "PASS")
		fmt.Fprintf(stdout, "TLS SPKI SHA-256:      %s\n", verified.TLSSPKISha256)
		fmt.Fprintf(stdout, "SNP MEASUREMENT:       %s\n", verified.Measurement)
		fmt.Fprintf(stdout, "Workload identity tag: %s\n", verified.WorkloadIdentityTag)
		fmt.Fprintf(stdout, "Workload:              %s %s\n",
			verified.WorkloadManifest.Workload, verified.WorkloadManifest.Version)
		fmt.Fprintf(stdout, "  image digest:        %s\n", verified.WorkloadManifest.ImageDigest)
		fmt.Fprintf(stdout, "  binary digest:       %s\n", verified.WorkloadManifest.BinaryDigest)
		fmt.Fprintf(stdout, "Trust bundle version:  %d (valid until %s)\n",
			verified.BundleVersion, verified.BundleValidUntil.Format(time.RFC3339))
	}
	return 0
}

// loadReleaseRootKey returns the release-root key at path, or the key built
// into the attest SDK when path is empty.
func loadReleaseRootKey(path string) (ed25519.PublicKey, error) {
	if path == "" {
		return attest.LoadBundledReleaseRoot()
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	return attest.ParseReleaseRoot(data)
}

// liveTLSSPKI dials the endpoint and returns SHA-256 of the leaf cert's
// SubjectPublicKeyInfo (DER).
func liveTLSSPKI(ctx context.Context, endpoint string) ([]byte, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	d := &tls.Dialer{
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: u.Hostname(),
		},
	}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	tc := conn.(*tls.Conn)
	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificates")
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return sum[:], nil
}

func requireHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%q is not an absolute http(s) URL", raw)
	}
	return nil
}

func joinURL(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = singleSlashJoin(u.Path, path)
	return u.String(), nil
}

func singleSlashJoin(a, b string) string {
	switch {
	case a == "" || a == "/":
		return b
	case len(a) > 0 && a[len(a)-1] == '/' && len(b) > 0 && b[0] == '/':
		return a + b[1:]
	case len(a) > 0 && a[len(a)-1] != '/' && len(b) > 0 && b[0] != '/':
		return a + "/" + b
	default:
		return a + b
	}
}
