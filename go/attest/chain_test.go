package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	sevtestdata "github.com/google/go-sev-guest/verify/testdata"
)

// fixtureCertTime is a moment when AMD's recorded test certificates are
// still valid (matches go-sev-guest's own test fixtures).
var fixtureCertTime = time.Date(2022, time.September, 24, 1, 0, 0, 0, time.UTC)

// chainFixture loads the real AMD VCEK + ASK + ARK chain from
// go-sev-guest's testdata and bundles it for our verifier.
func chainFixture(t *testing.T) (snpReport []byte, vcekChainPEM, amdRootPEM string) {
	t.Helper()
	// vcek.testcer is DER; re-encode as PEM and prepend to the ASK+ARK PEM
	// chain shipped as milan.testcer.
	vcek, err := x509.ParseCertificate(sevtestdata.VcekBytes)
	if err != nil {
		t.Fatalf("parse vcek der: %v", err)
	}
	vcekPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: vcek.Raw})
	chain := string(vcekPEM) + string(sevtestdata.MilanVcekBytes)

	// ARK is the self-signed cert in the milan PEM bundle.
	rest := []byte(sevtestdata.MilanVcekBytes)
	var arkPEM []byte
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		if string(c.RawSubject) == string(c.RawIssuer) {
			arkPEM = pem.EncodeToMemory(blk)
			break
		}
	}
	if len(arkPEM) == 0 {
		t.Fatal("could not find AMD ARK in milan bundle")
	}
	return sevtestdata.AttestationBytes, chain, string(arkPEM)
}

// buildEnvelopeForRealReport — removed; not used by the chain tests since
// REPORT_DATA in the real fixture is bound to a TLS key we don't control.
// Chain verification is exercised directly via verifyVCEKChainAndReport().

// TestVerifyVCEKChain_RealAMDFixture exercises the full chain + report
// signature verification against go-sev-guest's recorded AMD attestation.
//
// Because the REPORT_DATA field of the real fixture is bound to a TLS key
// we don't control, this test asserts only the chain + signature outcome:
// it verifies the unmodified fixture (signature valid → no chain error)
// and a tampered fixture (signature invalid → ErrSNPReportSignature).
func TestVerifyVCEKChain_RealAMDFixture(t *testing.T) {
	report, chain, root, _ := loadRealChain(t)

	// Happy path: real AMD signature should verify against the chain.
	if err := verifyVCEKChainAndReport(report, chain, root, fixtureCertTime); err != nil {
		t.Fatalf("verifyVCEKChainAndReport(real fixture): %v", err)
	}

	// Tamper with the SNP report → signature should fail.
	tampered := append([]byte(nil), report...)
	tampered[0x90] ^= 0xFF // flip a MEASUREMENT byte
	err := verifyVCEKChainAndReport(tampered, chain, root, fixtureCertTime)
	if !errors.Is(err, ErrSNPReportSignature) {
		t.Fatalf("tampered report: err=%v, want ErrSNPReportSignature", err)
	}

	// Wrong AMD root → chain build should fail.
	otherRoot := generateSelfSignedRootPEM(t)
	err = verifyVCEKChainAndReport(report, chain, otherRoot, fixtureCertTime)
	if !errors.Is(err, ErrVCEKChainInvalid) {
		t.Fatalf("wrong root: err=%v, want ErrVCEKChainInvalid", err)
	}

	// Empty AMD root → ErrAMDRootMissing.
	err = verifyVCEKChainAndReport(report, chain, "", fixtureCertTime)
	if !errors.Is(err, ErrAMDRootMissing) {
		t.Fatalf("empty root: err=%v, want ErrAMDRootMissing", err)
	}

	// Empty chain → ErrVCEKChainInvalid.
	err = verifyVCEKChainAndReport(report, "", root, fixtureCertTime)
	if !errors.Is(err, ErrVCEKChainInvalid) {
		t.Fatalf("empty chain: err=%v, want ErrVCEKChainInvalid", err)
	}
}

// TestVerify_RejectsSyntheticReportByDefault confirms the public Verify()
// API rejects a hand-built SNP report when SkipChainVerify is false.
func TestVerify_RejectsSyntheticReportByDefault(t *testing.T) {
	in, _, _ := fixture(t)
	in.SkipChainVerify = false
	// Need to also set a valid-looking AMD root + chain for the chain
	// verification to even run. Use the real AMD fixture root; the
	// synthetic report will still fail signature verification.
	_, chain, root, _ := loadRealChain(t)
	in.Envelope.VCEKChainPEM = chain

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	in.ReleaseRootPubKey = pub
	bundle := TrustBundle{
		Schema:                      TrustBundleSchemaV1,
		Version:                     1,
		ValidUntil:                  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		AllowedHWMeasurements:       []string{strings.Repeat("cc", 48)},
		AllowedWorkloadIdentityTags: []string{strings.Repeat("bb", 32)},
		MinTCB:                      MinTCB{BootLoader: 9, SNP: 22, Microcode: 219},
		AMDRootCAPEM:                root,
	}
	in.BundleJWS = makeBundle(t, priv, bundle)

	_, err := Verify(in)
	if !errors.Is(err, ErrSNPReportSignature) && !errors.Is(err, ErrVCEKChainInvalid) {
		t.Fatalf("synthetic report with SkipChainVerify=false: err=%v, want ErrSNPReportSignature or ErrVCEKChainInvalid", err)
	}
}

// loadRealChain caches the chain fixture parse across subtests.
func loadRealChain(t *testing.T) (report []byte, chain, root string, vcek *x509.Certificate) {
	t.Helper()
	report, chain, root = chainFixture(t)
	certs, err := parsePEMCerts(chain)
	if err != nil {
		t.Fatalf("parse chain: %v", err)
	}
	vcek = pickLeaf(certs)
	if vcek == nil {
		t.Fatal("no leaf in chain")
	}
	return
}

// generateSelfSignedRootPEM produces a throwaway CA cert for "wrong root"
// negative tests. Uses the keys package's generic ed25519 key as the
// signing material is unimportant here.
func generateSelfSignedRootPEM(t *testing.T) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-root"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageCertSign,
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Compile-time guard kept (none needed currently).
var _ = strings.Contains

// TestVerifyVCEKChain_MultipleRoots confirms a trust bundle whose
// amd_root_ca_pem concatenates several self-signed AMD roots (e.g.
// Milan ARK + Genoa ARK + Turin ARK) verifies correctly as long as one
// of them is the actual issuer of the chain. This is the dual-fleet
// migration story: during a cutover, the published bundle lists every
// CPU generation in the active fleet, and the SDK accepts evidence
// rooted at any of them.
func TestVerifyVCEKChain_MultipleRoots(t *testing.T) {
	report, chain, milanARK, _ := loadRealChain(t)
	otherRoot := generateSelfSignedRootPEM(t) // stand-in for "Genoa ARK"

	cases := []struct {
		name string
		pem  string
	}{
		{"milan_then_genoa", milanARK + otherRoot},
		{"genoa_then_milan", otherRoot + milanARK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyVCEKChainAndReport(report, chain, tc.pem, fixtureCertTime); err != nil {
				t.Fatalf("multi-root bundle: %v", err)
			}
		})
	}

	// And: a bundle with only the unrelated root must still fail, so the
	// multi-root acceptance is not just "trust anybody".
	if err := verifyVCEKChainAndReport(report, chain, otherRoot, fixtureCertTime); !errors.Is(err, ErrVCEKChainInvalid) {
		t.Fatalf("only-unrelated root: err=%v, want ErrVCEKChainInvalid", err)
	}
}
