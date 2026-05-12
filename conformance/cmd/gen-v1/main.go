// Command gen-v1 produces a deterministic-shape conformance fixture set
// for the bare-metal SEV-SNP envelope schema (tresor.attestation/v1).
//
// Output layout (under <outdir>/):
//
//	envelope.json           — GET /attestation response
//	bundle.jws              — trust-bundle JWS (compact)
//	release-root.pub.pem    — pinned Ed25519 release-root pub key (PEM)
//	live_tls_spki.bin       — raw 32 bytes the verifier must pass as live SPKI
//	expected.json           — the VerifiedTuple every SDK must return
//
// The fixtures are NOT byte-stable across runs (fresh keys each time);
// the goal is shape and algorithmic agreement, not reproducibility of
// the bytes themselves. Regenerate by running `go run ./conformance/cmd/gen-v1 conformance/fixtures/v1`.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// Constants chosen to be deterministic-shape and easy to eyeball in
// committed JSON: the live SPKI is "11"*32, the workload identity tag
// is derived from a fixed manifest, the measurement is "ab"*48.
const (
	measurementHex = "abababababababababababababababababababababababababababababababab" +
		"abababababababababababababababab" // 96 hex (48 bytes)
	workload         = "router"
	trustBundleURL   = "https://trust.example.test/api/router.json"
	manifestVersion  = "v1.42.3"
	imageDigestHex64 = "0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e"
	binaryDigestHex  = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
)

func main() {
	delegated := flag.Bool("delegated", false,
		"emit a fixture set whose bundle includes delegated_keys.workload_manifest "+
			"and whose in-image manifest is signed by that delegated key (spec §10).")
	sigtransform := flag.String("sigtransform", "",
		"if set to \"sha256\", emit a bundle JWS whose protected header carries "+
			"`crit:[\"tresor_sigtransform\"]` and `tresor_sigtransform:\"sha256\"`. "+
			"This mirrors what YubiKey-PIV-signed prod bundles look like (spec §8b).")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(),
			"usage: gen-v1 [-delegated] [-sigtransform sha256] <outdir>\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	outdir := flag.Arg(0)
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		log.Fatalf("mkdir %s: %v", outdir, err)
	}

	// 1. Release-root keypair (signs the trust bundle).
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	must("ed25519 gen", err)

	// 1b. Workload-manifest keypair (delegated mode only). Distinct from
	// the release root: the bundle binds it via delegated_keys, and the
	// in-image manifest JWS is signed by it. This mirrors the production
	// two-tier model where the release root lives on a YubiKey and the
	// workload-manifest key is provisioned to CI as a PEM secret.
	var (
		manifestPriv = rootPriv
		manifestPub  = rootPub
	)
	if *delegated {
		manifestPub, manifestPriv, err = ed25519.GenerateKey(rand.Reader)
		must("ed25519 gen workload-manifest", err)
	}

	// 2. Live TLS SPKI placeholder — fixed 32 bytes for determinism.
	liveSPKI := make([]byte, 32)
	for i := range liveSPKI {
		liveSPKI[i] = 0x11
	}
	spkiHex := hex.EncodeToString(liveSPKI)

	// 3. AMD-shape ECDSA-P384 chain (synthetic ARK -> ASK -> VCEK).
	rootCert, rootKey := selfSignedCA("Synthetic AMD ARK")
	askCert, askKey := signedCA("Synthetic ASK", rootCert, rootKey)
	vcekCert, vcekKey := signedLeaf("Synthetic VCEK", askCert, askKey)

	chainPEM := certPEM(vcekCert) + certPEM(askCert)
	rootPEM := certPEM(rootCert)

	// 4. Workload-identity manifest + JWS, tag = SHA-256(jws).
	manifest := map[string]any{
		"schema":        "workload-identity/v1",
		"workload":      workload,
		"version":       manifestVersion,
		"image_digest":  "sha256:" + imageDigestHex64,
		"binary_digest": "sha256:" + binaryDigestHex,
		"build_metadata": map[string]any{
			"git_commit": "f00ba7",
			"builder":    "conformance/gen-v1",
		},
	}
	manifestJWS := signJWS(manifest, manifestPriv)
	tagSum := sha256.Sum256([]byte(manifestJWS))
	tagHex := hex.EncodeToString(tagSum[:])

	// 5. Synthetic SNP report bound to (spki || tag) and signed by VCEK.
	rd := sha256.New()
	rd.Write(liveSPKI)
	rd.Write(tagSum[:])
	reportData := rd.Sum(nil)
	const (
		bootLoader = uint8(9)
		snpTCB     = uint8(22)
		microcode  = uint8(219)
	)
	body := buildSNPBody(reportData, mustHex(measurementHex), bootLoader, snpTCB, microcode)
	report := signSNPBody(body, vcekKey)

	// 6. Trust bundle, valid for 100 years from now (so the committed
	//    fixture stays usable for the lifetime of the SDK).
	now := time.Now().UTC().Truncate(time.Second)
	validUntil := now.AddDate(100, 0, 0)
	bundle := map[string]any{
		"schema":                         "tresor.trust-bundle/v1",
		"version":                        1,
		"workload":                       workload,
		"issued_at":                      now.Format(time.RFC3339),
		"valid_until":                    validUntil.Format(time.RFC3339),
		"allowed_hw_measurements":        []string{measurementHex},
		"allowed_workload_identity_tags": []string{tagHex},
		"min_tcb": map[string]any{
			"boot_loader": int(bootLoader),
			"snp":         int(snpTCB),
			"microcode":   int(microcode),
		},
		"amd_root_ca_pem": rootPEM,
		"receipt_jwks":    map[string]any{"keys": []any{}},
	}
	if *delegated {
		// Bind the workload-manifest key into the bundle. Verifiers
		// MUST use this key (not release-root) to verify the in-image
		// manifest JWS when this field is present.
		spki, err := x509.MarshalPKIXPublicKey(manifestPub)
		must("marshal manifest pub", err)
		kidSum := sha256.Sum256(spki)
		bundle["delegated_keys"] = map[string]any{
			"workload_manifest": map[string]any{
				"kid":            hex.EncodeToString(kidSum[:8]),
				"alg":            "EdDSA",
				"raw_pubkey_hex": hex.EncodeToString(manifestPub),
			},
		}
	}
	bundleJWS := signJWSTransform(bundle, rootPriv, *sigtransform)

	// 7. Envelope.
	envelope := map[string]any{
		"schema":                         "tresor.attestation/v1",
		"workload":                       workload,
		"snp_report_b64":                 base64.StdEncoding.EncodeToString(report),
		"vcek_chain_pem":                 chainPEM,
		"tls_spki_sha256":                spkiHex,
		"workload_identity_tag":          tagHex,
		"workload_identity_manifest_jws": manifestJWS,
		"trust_bundle_url":               trustBundleURL,
		"issued_at":                      now.Format(time.RFC3339),
		"max_age_seconds":                600,
	}

	// 8. Expected verified tuple. SDK tests load this and compare.
	expected := map[string]any{
		// Reference time SDK tests should use as `now` so cert
		// validity and bundle expiry hold for 100 years.
		"now":                       now.Format(time.RFC3339),
		"tls_spki_sha256":           spkiHex,
		"measurement":               measurementHex,
		"workload_identity_tag":     tagHex,
		"bundle_version":            1,
		"bundle_valid_until":        validUntil.Format(time.RFC3339),
		"workload_manifest_version": manifestVersion,
		"workload_manifest_workload": workload,
	}

	writeJSON(filepath.Join(outdir, "envelope.json"), envelope)
	write(filepath.Join(outdir, "bundle.jws"), []byte(bundleJWS))
	write(filepath.Join(outdir, "release-root.pub.pem"), ed25519PubPEM(rootPub))
	if *delegated {
		// Informational: the delegated key the bundle binds.
		// Verifiers don't need this file (they extract the key from
		// the bundle), but committing it makes audit easier.
		write(filepath.Join(outdir, "workload-manifest.pub.pem"), ed25519PubPEM(manifestPub))
	}
	write(filepath.Join(outdir, "live_tls_spki.bin"), liveSPKI)
	writeJSON(filepath.Join(outdir, "expected.json"), expected)
	fmt.Printf("wrote conformance fixtures to %s\n", outdir)
}

// ── primitives ────────────────────────────────────────────────────────

func must(label string, err error) {
	if err != nil {
		log.Fatalf("%s: %v", label, err)
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	must("hex "+s, err)
	return b
}

func write(path string, data []byte) {
	must("write "+path, os.WriteFile(path, data, 0o644))
}

func writeJSON(path string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	must("marshal "+path, err)
	write(path, append(b, '\n'))
}

func selfSignedCA(cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must("ecdsa", err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(100, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must("create root", err)
	cert, err := x509.ParseCertificate(der)
	must("parse root", err)
	return cert, key
}

func signedCA(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must("ecdsa", err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(50, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	must("create ca", err)
	cert, err := x509.ParseCertificate(der)
	must("parse ca", err)
	return cert, key
}

func signedLeaf(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must("ecdsa", err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(20, 0, 0),
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	must("create leaf", err)
	cert, err := x509.ParseCertificate(der)
	must("parse leaf", err)
	return cert, key
}

func certPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func ed25519PubPEM(pub ed25519.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	must("marshal ed25519 pub", err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// signJWS produces a compact-JWS with EdDSA, header `{"alg":"EdDSA","typ":"JWT"}`.
func signJWS(payload any, priv ed25519.PrivateKey) string {
	return signJWSTransform(payload, priv, "")
}

// signJWSTransform is like signJWS but optionally adds the
// `tresor_sigtransform` JWS protected-header extension. transform=""
// is the standard JWS path; transform="sha256" causes the signed bytes
// to be SHA-256 of the standard signing input (spec §8b, YubiKey PIV
// input-cap workaround).
func signJWSTransform(payload any, priv ed25519.PrivateKey, transform string) string {
	var header []byte
	switch transform {
	case "":
		header = []byte(`{"alg":"EdDSA","typ":"JWT"}`)
	case "sha256":
		header = []byte(`{"alg":"EdDSA","typ":"JWT","crit":["tresor_sigtransform"],"tresor_sigtransform":"sha256"}`)
	default:
		log.Fatalf("unsupported sigtransform: %q", transform)
	}
	hb := base64.RawURLEncoding.EncodeToString(header)
	pb, err := json.Marshal(payload)
	must("marshal payload", err)
	pbEnc := base64.RawURLEncoding.EncodeToString(pb)
	signingInput := []byte(hb + "." + pbEnc)
	var toSign []byte
	if transform == "sha256" {
		d := sha256.Sum256(signingInput)
		toSign = d[:]
	} else {
		toSign = signingInput
	}
	sig := ed25519.Sign(priv, toSign)
	return string(signingInput) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// buildSNPBody constructs the 0x2A0-byte signed region of an SNP report.
func buildSNPBody(reportData, measurement []byte, bootLoader, snp, microcode uint8) []byte {
	body := make([]byte, 0x2A0)
	if len(reportData) < 32 {
		log.Fatalf("reportData < 32 bytes")
	}
	if len(measurement) != 48 {
		log.Fatalf("measurement != 48 bytes")
	}
	// VERSION at offset 0x00 (uint32 LE). go-sev-guest accepts 2..5.
	body[0x00] = 2
	// POLICY at offset 0x08 (uint64 LE). Bit 17 is reserved=1.
	// Set bits: ABIMinor=0, ABIMajor=0, SMT=1 (bit 16), Reserved=1 (bit 17).
	// 17/8 = 2 -> body[0x0A] bit 1 (=0x02), bit 0 (=0x01) for SMT (bit 16).
	body[0x0A] = 0x03
	// SIGNATURE_ALGO at offset 0x34 (uint32 LE). 1 = ECDSA-P384-SHA384.
	body[0x34] = 1
	copy(body[0x50:0x90], reportData)        // REPORT_DATA[0:32]; rest stays 0
	copy(body[0x90:0xC0], measurement)       // MEASUREMENT
	body[0x180] = bootLoader
	body[0x186] = snp
	body[0x187] = microcode
	return body
}

// signSNPBody appends the AMD-format ECDSA-P384 signature region (R, S
// little-endian, 72 bytes each, padded to 512 total) to the body.
func signSNPBody(body []byte, key *ecdsa.PrivateKey) []byte {
	digest := sha384sum(body)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	must("ecdsa sign", err)
	sig := make([]byte, 512)
	copyLE(sig[0:72], r.Bytes())
	copyLE(sig[72:144], s.Bytes())
	out := make([]byte, len(body)+len(sig))
	copy(out, body)
	copy(out[len(body):], sig)
	return out
}

func sha384sum(b []byte) []byte {
	h := newHash384()
	h.Write(b)
	return h.Sum(nil)
}

// copyLE writes the big-endian integer bytes `be` into `dst` in
// little-endian order, padding with zeros to fill `dst`.
func copyLE(dst, be []byte) {
	if len(be) > len(dst) {
		log.Fatalf("integer too big: %d > %d", len(be), len(dst))
	}
	for i, b := range be {
		dst[len(be)-1-i] = b
	}
}

// indirection so we don't pull crypto/sha512 directly at top.
func newHash384() interface {
	Write([]byte) (int, error)
	Sum([]byte) []byte
} {
	return sha384New()
}

// avoid an extra import line.
var _ = errors.New
var _ = binary.BigEndian
