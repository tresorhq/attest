// Command mock-workload runs a local HTTPS endpoint that looks like a
// Tresor `tresor.attestation/v1` workload to the SDK examples. It lets
// the examples-live CI matrix exercise all three SDKs end-to-end without
// needing a real TEE or a live fleet.
//
// On startup it:
//
//  1. Generates a fresh ECDSA-P256 TLS server keypair and self-signed cert
//     for the listening hostname (default 127.0.0.1).
//  2. Computes the SHA-256 of the cert's SubjectPublicKeyInfo (SPKI).
//  3. Generates a synthetic AMD-shape SEV-SNP envelope + EdDSA-signed
//     trust bundle whose REPORT_DATA binds to (spki || tag).
//  4. Writes the release-root pub key PEM to <state-dir>/release-root.pub.pem
//     so the SDK examples can pin it via env (TRESOR_RELEASE_ROOT_PEM).
//  5. Serves:
//     GET /attestation         → envelope JSON
//     GET <trust_bundle_url>   → trust bundle JWS
//     GET /v1/models           → fake OpenAI-style payload
//
// All of /v1/* requires no auth so node-openai can also drive it.
//
// Usage:
//
//	mock-workload [-addr 127.0.0.1:8443] [-state-dir /tmp/tresor-mock]
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	measurementHex = "abababababababababababababababababababababababababababababababab" +
		"abababababababababababababababab"
	workload        = "router"
	manifestVersion = "v1.42.3"
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 2 * time.Minute
	maxHeaderBytes    = 1 << 20
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "TLS listen address")
	stateDir := flag.String("state-dir", "", "directory to write release-root.pub.pem and tls.crt (default: temp dir)")
	flag.Parse()

	dir := *stateDir
	if dir == "" {
		var err error
		dir, err = os.MkdirTemp("", "tresor-mock-")
		check("mkdtemp", err)
	}
	check("mkdir state dir", os.MkdirAll(dir, 0o755))

	host, _, err := net.SplitHostPort(*addr)
	check("parse addr", err)

	// 1. TLS server cert.
	tlsCert, tlsCertPEM, spki := makeTLSServerCert(host)

	// 2. Synthetic AMD chain + release root + trust bundle.
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	check("ed25519", err)
	releasePEM := ed25519PubPEM(rootPub)
	check("write release-root.pub.pem", os.WriteFile(filepath.Join(dir, "release-root.pub.pem"), releasePEM, 0o644))
	// Hex form mirrors the bundled SDK placeholder format
	// (python/src/attest/data/release-root.pub).
	releaseHex := []byte(hex.EncodeToString(rootPub) + "\n")
	check("write release-root.pub", os.WriteFile(filepath.Join(dir, "release-root.pub"), releaseHex, 0o644))
	check("write tls.crt", os.WriteFile(filepath.Join(dir, "tls.crt"), tlsCertPEM, 0o644))

	rootCert, rootKey := selfSignedCA("Synthetic AMD ARK")
	askCert, askKey := signedCA("Synthetic ASK", rootCert, rootKey)
	vcekCert, vcekKey := signedLeaf("Synthetic VCEK", askCert, askKey)
	chainPEM := certPEM(vcekCert) + certPEM(askCert)
	rootCertPEM := certPEM(rootCert)

	manifest := map[string]any{
		"schema":        "workload-identity/v1",
		"workload":      workload,
		"version":       manifestVersion,
		"image_digest":  "sha256:" + repeatHex("0e", 32),
		"binary_digest": "sha256:" + repeatHex("a1", 32),
		"build_metadata": map[string]any{
			"git_commit": "f00ba7",
			"builder":    "conformance/mock-workload",
		},
	}
	manifestJWS := signJWS(manifest, rootPriv)
	tagSum := sha256.Sum256([]byte(manifestJWS))
	tagHex := hex.EncodeToString(tagSum[:])

	rd := sha256.New()
	rd.Write(spki)
	rd.Write(tagSum[:])
	reportData := rd.Sum(nil)
	body := buildSNPBody(reportData, mustHex(measurementHex), 9, 22, 219)
	report := signSNPBody(body, vcekKey)

	now := time.Now().UTC().Truncate(time.Second)
	bundleURL := fmt.Sprintf("https://%s/.well-known/tresor/trust-bundle.jws", *addr)
	bundle := map[string]any{
		"schema":                         "tresor.trust-bundle/v1",
		"version":                        1,
		"workload":                       workload,
		"issued_at":                      now.Format(time.RFC3339),
		"valid_until":                    now.AddDate(1, 0, 0).Format(time.RFC3339),
		"allowed_hw_measurements":        []string{measurementHex},
		"allowed_workload_identity_tags": []string{tagHex},
		"min_tcb": map[string]any{
			"boot_loader": 9, "snp": 22, "microcode": 219,
		},
		"amd_root_ca_pem": rootCertPEM,
		"receipt_jwks":    map[string]any{"keys": []any{}},
	}
	bundleJWS := signJWS(bundle, rootPriv)

	envelope := map[string]any{
		"schema":                         "tresor.attestation/v1",
		"workload":                       workload,
		"snp_report_b64":                 base64.StdEncoding.EncodeToString(report),
		"vcek_chain_pem":                 chainPEM,
		"tls_spki_sha256":                hex.EncodeToString(spki),
		"workload_identity_tag":          tagHex,
		"workload_identity_manifest_jws": manifestJWS,
		"trust_bundle_url":               bundleURL,
		"issued_at":                      now.Format(time.RFC3339),
		"max_age_seconds":                600,
	}
	envelopeJSON, _ := json.Marshal(envelope)

	// 3. HTTP handlers.
	bundlePath, err := url.Parse(bundleURL)
	check("parse bundle url", err)

	mux := http.NewServeMux()
	mux.HandleFunc("/attestation", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(envelopeJSON)
	})
	mux.HandleFunc(bundlePath.Path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jose")
		_, _ = w.Write([]byte(bundleJWS))
	})
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"mock-model","object":"model"}]}` + "\n"))
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"mock","object":"chat.completion","model":"mock-model","choices":[{"index":0,"message":{"role":"assistant","content":"hello from the tresor mock workload"},"finish_reason":"stop"}]}` + "\n"))
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12},
	}
	log.Printf("mock workload listening on https://%s", *addr)
	log.Printf("  release-root pubkey: %s", filepath.Join(dir, "release-root.pub.pem"))
	log.Printf("  tls cert:            %s", filepath.Join(dir, "tls.crt"))
	if err := srv.ListenAndServeTLS("", ""); err != nil {
		log.Fatalf("serve: %v", err)
	}
}

// ── helpers (mirrors gen-v1 with TLS additions) ─────────────────────────

func check(label string, err error) {
	if err != nil {
		log.Fatalf("%s: %v", label, err)
	}
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	check("hex", err)
	return b
}

func repeatHex(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func makeTLSServerCert(host string) (tls.Certificate, []byte, []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check("server key", err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		IPAddresses:  []net.IP{net.ParseIP(host)},
		DNSNames:     []string{host},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	check("server cert", err)
	cert, err := x509.ParseCertificate(der)
	check("parse server cert", err)
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	check("marshal key", err)
	tlsCert, err := tls.X509KeyPair(
		pemBytes,
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
	)
	check("tls.X509KeyPair", err)
	return tlsCert, pemBytes, spki[:]
}

func selfSignedCA(cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	check("ecdsa", err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	check("create root", err)
	cert, err := x509.ParseCertificate(der)
	check("parse root", err)
	return cert, key
}

func signedCA(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	check("ecdsa", err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	check("create ca", err)
	cert, err := x509.ParseCertificate(der)
	check("parse ca", err)
	return cert, key
}

func signedLeaf(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	check("ecdsa", err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		IsCA:                  false,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	check("create leaf", err)
	cert, err := x509.ParseCertificate(der)
	check("parse leaf", err)
	return cert, key
}

func certPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func ed25519PubPEM(pub ed25519.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	check("marshal", err)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func signJWS(payload any, priv ed25519.PrivateKey) string {
	header := []byte(`{"alg":"EdDSA","typ":"JWT"}`)
	hb := base64.RawURLEncoding.EncodeToString(header)
	pb, _ := json.Marshal(payload)
	pbEnc := base64.RawURLEncoding.EncodeToString(pb)
	signingInput := hb + "." + pbEnc
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func buildSNPBody(reportData, measurement []byte, bootLoader, snp, microcode uint8) []byte {
	body := make([]byte, 0x2A0)
	body[0x00] = 2          // VERSION
	body[0x0A] = 0x03       // POLICY: SMT(16)=1, Reserved(17)=1
	body[0x34] = 1          // SIGNATURE_ALGO = ECDSA-P384-SHA384
	copy(body[0x50:0x90], reportData)
	copy(body[0x90:0xC0], measurement)
	body[0x180] = bootLoader
	body[0x186] = snp
	body[0x187] = microcode
	return body
}

func signSNPBody(body []byte, key *ecdsa.PrivateKey) []byte {
	digest := sha384sum(body)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	check("ecdsa sign", err)
	sig := make([]byte, 512)
	copyLE(sig[0:72], r.Bytes())
	copyLE(sig[72:144], s.Bytes())
	out := make([]byte, len(body)+len(sig))
	copy(out, body)
	copy(out[len(body):], sig)
	return out
}

func copyLE(dst, be []byte) {
	for i, b := range be {
		dst[len(be)-1-i] = b
	}
}
