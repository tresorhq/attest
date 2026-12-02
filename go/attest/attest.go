// Package attest implements the spec §9.2 client-side verifier for the
// Tresor attested-API-pinning protocol. It is platform-independent: any
// caller (CLI, SDK, integration test) feeds it a fetched attestation
// envelope and trust bundle plus the live TLS SPKI hash, and the verifier
// returns either a verified tuple or a typed error.
//
// See docs/specs/proposed/attested-api-pinning.md.
package attest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	sevverify "github.com/google/go-sev-guest/verify"
)

// SchemaV1 is the attestation envelope schema this package understands.
const SchemaV1 = "tresor.attestation/v1"

// TrustBundleSchemaV1 is the trust bundle schema this package understands.
const TrustBundleSchemaV1 = "tresor.trust-bundle/v1"

// Envelope is the JSON returned by GET /attestation (spec §7).
type Envelope struct {
	Schema                       string `json:"schema"`
	Workload                     string `json:"workload"`
	SNPReportB64                 string `json:"snp_report_b64"`
	VCEKChainPEM                 string `json:"vcek_chain_pem"`
	TLSSPKISha256                string `json:"tls_spki_sha256"`
	WorkloadIdentityTag          string `json:"workload_identity_tag"`
	// WorkloadIdentityManifestJWS is the release-root-signed manifest
	// (compact-serialised JWS) whose SHA-256 equals WorkloadIdentityTag.
	// See spec §5.1 / §6 (workload-bound-attestation).
	WorkloadIdentityManifestJWS string `json:"workload_identity_manifest_jws"`
	TrustBundleURL               string `json:"trust_bundle_url"`
	IssuedAt                     string `json:"issued_at"`
	MaxAgeSeconds                int    `json:"max_age_seconds"`
}

// WorkloadManifestSchemaV1 is the workload-identity manifest schema.
const WorkloadManifestSchemaV1 = "workload-identity/v1"

// WorkloadManifest is the JSON payload of the workload-identity JWS
// (spec §5.1).
type WorkloadManifest struct {
	Schema        string         `json:"schema"`
	Workload      string         `json:"workload"`
	Version       string         `json:"version"`
	ImageDigest   string         `json:"image_digest"`
	BinaryDigest  string         `json:"binary_digest"`
	BuildMetadata map[string]any `json:"build_metadata"`
}

// TrustBundle is the JSON payload of the JWS at trust_bundle_url (spec §8).
type TrustBundle struct {
	Schema                      string         `json:"schema"`
	Version                     int            `json:"version"`
	Workload                    string         `json:"workload"`
	IssuedAt                    string         `json:"issued_at"`
	ValidUntil                  string         `json:"valid_until"`
	AllowedHWMeasurements       []string       `json:"allowed_hw_measurements"`
	AllowedWorkloadIdentityTags []string       `json:"allowed_workload_identity_tags"`
	MinTCB                      MinTCB         `json:"min_tcb"`
	AMDRootCAPEM                string         `json:"amd_root_ca_pem"`
	ReceiptJWKS                 map[string]any `json:"receipt_jwks"`

	// DelegatedKeys, when non-nil, names downstream signing keys that
	// the bundle's release-root key endorses (spec §10 two-tier model,
	// added 2026-05). When DelegatedKeys.WorkloadManifest is present,
	// SDKs verify the in-image workload-identity manifest JWS under
	// that key instead of under the release-root key. Older bundles
	// omit this field entirely; SDKs then fall back to the release-
	// root key (single-key model, back-compat).
	DelegatedKeys *DelegatedKeys `json:"delegated_keys,omitempty"`

	// AllowedVTPMPCRs maps a PCR index to its approved SHA-256 values.
	// Required to verify a v1.az-snp-vtpm envelope; unused by v1.
	AllowedVTPMPCRs map[string][]string `json:"allowed_vtpm_pcrs,omitempty"`
}

// DelegatedKeys lists keys the release-root authorizes via this bundle.
// Only `workload_manifest` is defined today; the struct is open so the
// schema can grow without breaking older verifiers.
type DelegatedKeys struct {
	WorkloadManifest *DelegatedKey `json:"workload_manifest,omitempty"`
}

// DelegatedKey is one delegated Ed25519 key advertised in the bundle.
// Verifiers MUST treat the bundle JWS signature as the authorization
// for this key — the release root signs the bundle, the bundle names
// the delegate, the delegate signs the in-image manifest.
type DelegatedKey struct {
	Kid          string `json:"kid"`
	Alg          string `json:"alg"`            // "EdDSA"
	RawPubkeyHex string `json:"raw_pubkey_hex"` // 64 hex chars (32-byte Ed25519)
}

// MinTCB lists the TCB floor the bundle requires.
type MinTCB struct {
	BootLoader uint8 `json:"boot_loader"`
	SNP        uint8 `json:"snp"`
	Microcode  uint8 `json:"microcode"`
}

// VerifiedTuple is what callers cache after a successful Verify().
type VerifiedTuple struct {
	TLSSPKISha256       string
	Measurement         string
	WorkloadIdentityTag string
	BundleVersion       int
	BundleValidUntil    time.Time
	// WorkloadManifest is the verified manifest payload extracted from
	// Envelope.WorkloadIdentityManifestJWS. Callers should display
	// Version + ImageDigest from here, NOT from the unverified envelope.
	WorkloadManifest WorkloadManifest
}

// Sentinel errors so callers can branch programmatically (the SDK turns
// these into typed exceptions).
var (
	ErrSchemaMismatch         = errors.New("attest: envelope/bundle schema mismatch")
	ErrBundleSignature        = errors.New("attest: trust bundle JWS signature invalid")
	ErrBundleExpired          = errors.New("attest: trust bundle expired")
	ErrMeasurementNotAllowed  = errors.New("attest: SNP MEASUREMENT not in trust bundle allowlist")
	ErrIdentityTagNotAllowed  = errors.New("attest: workload_identity_tag not in trust bundle allowlist")
	ErrTCBBelowFloor          = errors.New("attest: SNP REPORTED_TCB below trust bundle min_tcb")
	ErrReportDataMismatch     = errors.New("attest: SNP REPORT_DATA does not match SHA-256(spki || tag)")
	ErrSPKIMismatch           = errors.New("attest: live TLS SPKI does not match attestation envelope")
	ErrSNPParse               = errors.New("attest: cannot parse SNP report")
	ErrJWSParse               = errors.New("attest: cannot parse trust bundle JWS")
	ErrUnsupportedJWSAlgo     = errors.New("attest: unsupported JWS alg (only EdDSA)")
	ErrVCEKChainInvalid       = errors.New("attest: VCEK certificate chain invalid")
	ErrSNPReportSignature     = errors.New("attest: SNP report signature invalid")
	ErrAMDRootMissing         = errors.New("attest: trust bundle missing amd_root_ca_pem")
	ErrWorkloadManifestSignatureInvalid = errors.New("attest: workload identity manifest JWS signature invalid")
	ErrWorkloadManifestTagMismatch      = errors.New("attest: workload identity manifest JWS hash != workload_identity_tag")
	ErrWorkloadManifestMismatch         = errors.New("attest: workload identity manifest workload field != envelope workload")
	ErrWorkloadManifestMalformed        = errors.New("attest: workload identity manifest JWS unparseable")
)

// Inputs bundles everything Verify needs.
type Inputs struct {
	Envelope          Envelope
	BundleJWS         string            // raw JWS compact serialization
	ReleaseRootPubKey ed25519.PublicKey  // 32 bytes
	LiveTLSSPKI       []byte             // 32 bytes
	Now               time.Time          // override for testing; zero → time.Now()

	// SkipChainVerify disables VCEK chain + SNP report signature verification.
	// MUST remain false in production. Only set true in unit tests that use
	// hand-crafted SNP report fixtures with no real AMD signature.
	SkipChainVerify bool
}

// Verify runs the spec §9.2 algorithm. On success returns the VerifiedTuple
// to cache. On failure returns a sentinel error wrapped with context.
func Verify(in Inputs) (*VerifiedTuple, error) {
	if in.Envelope.Schema != SchemaV1 {
		return nil, fmt.Errorf("%w: envelope schema=%q want=%q", ErrSchemaMismatch, in.Envelope.Schema, SchemaV1)
	}

	bundle, err := verifyBundleJWS(in.BundleJWS, in.ReleaseRootPubKey)
	if err != nil {
		return nil, err
	}
	if bundle.Schema != TrustBundleSchemaV1 {
		return nil, fmt.Errorf("%w: bundle schema=%q want=%q", ErrSchemaMismatch, bundle.Schema, TrustBundleSchemaV1)
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	validUntil, err := time.Parse(time.RFC3339, bundle.ValidUntil)
	if err != nil {
		return nil, fmt.Errorf("%w: bad valid_until: %v", ErrBundleExpired, err)
	}
	if now.After(validUntil) {
		return nil, fmt.Errorf("%w: valid_until=%s now=%s", ErrBundleExpired, bundle.ValidUntil, now.Format(time.RFC3339))
	}

	// Step 2: parse SNP report binary.
	snpReport, err := base64.StdEncoding.DecodeString(in.Envelope.SNPReportB64)
	if err != nil {
		// Try URL-safe decoding too.
		snpReport, err = base64.RawURLEncoding.DecodeString(in.Envelope.SNPReportB64)
		if err != nil {
			return nil, fmt.Errorf("%w: base64: %v", ErrSNPParse, err)
		}
	}
	measurementHex, err := extractSNPMeasurement(snpReport)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSNPParse, err)
	}
	reportData, err := extractSNPReportData(snpReport)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSNPParse, err)
	}
	tcb, err := extractSNPReportedTCB(snpReport)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSNPParse, err)
	}

	// Step 2 (cont.): VCEK chain + SNP report signature verification.
	// This is the hardware root-of-trust check: it proves AMD silicon
	// produced this report, not just that the report bytes happen to look
	// correct.
	if !in.SkipChainVerify {
		if err := verifyVCEKChainAndReport(snpReport, in.Envelope.VCEKChainPEM, bundle.AMDRootCAPEM, now); err != nil {
			return nil, err
		}
	}

	// Step 3: allowlists.
	if !containsFold(bundle.AllowedHWMeasurements, measurementHex) {
		return nil, fmt.Errorf("%w: measurement=%s allowed=%v", ErrMeasurementNotAllowed, measurementHex, bundle.AllowedHWMeasurements)
	}
	if !containsFold(bundle.AllowedWorkloadIdentityTags, in.Envelope.WorkloadIdentityTag) {
		return nil, fmt.Errorf("%w: tag=%s allowed=%v", ErrIdentityTagNotAllowed, in.Envelope.WorkloadIdentityTag, bundle.AllowedWorkloadIdentityTags)
	}

	// Step 7 / 7a / 7b: workload-identity manifest binding
	// (spec workload-bound-attestation §6).
	//
	//   7  — verify JWS signature under the workload-manifest key
	//        (delegated by the release root via the bundle's
	//        `delegated_keys.workload_manifest` field, spec §10). For
	//        bundles without that field (pre-2026-05) we fall back to
	//        the release-root key, preserving back-compat.
	//   7a — SHA-256(jws) == workload_identity_tag (binds the JWS bytes
	//        to the tag the workload submitted; the tag is in turn bound
	//        into REPORT_DATA, so the SNP report attests to *these*
	//        signed bytes).
	//   7b — manifest.workload == envelope.workload (a router image
	//        cannot present an orchestrator manifest).
	manifestKey, err := workloadManifestVerificationKey(bundle, in.ReleaseRootPubKey)
	if err != nil {
		return nil, err
	}
	manifest, err := verifyWorkloadIdentityManifest(
		in.Envelope.WorkloadIdentityManifestJWS,
		in.Envelope.WorkloadIdentityTag,
		in.Envelope.Workload,
		manifestKey,
	)
	if err != nil {
		return nil, err
	}

	// Step 4: TCB floor.
	if tcb.BootLoader < bundle.MinTCB.BootLoader || tcb.SNP < bundle.MinTCB.SNP || tcb.Microcode < bundle.MinTCB.Microcode {
		return nil, fmt.Errorf("%w: have boot_loader=%d snp=%d microcode=%d, want >= %d/%d/%d",
			ErrTCBBelowFloor,
			tcb.BootLoader, tcb.SNP, tcb.Microcode,
			bundle.MinTCB.BootLoader, bundle.MinTCB.SNP, bundle.MinTCB.Microcode)
	}

	// Step 5: REPORT_DATA binding.
	expectedRD, err := computeExpectedReportData(in.Envelope.TLSSPKISha256, in.Envelope.WorkloadIdentityTag)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrReportDataMismatch, err)
	}
	if !equalBytes(reportData[:32], expectedRD) {
		return nil, fmt.Errorf("%w: report_data[0:32]=%x expected=%x",
			ErrReportDataMismatch, reportData[:32], expectedRD)
	}

	// Step 6: live TLS SPKI binding.
	envelopeSPKI, err := hex.DecodeString(in.Envelope.TLSSPKISha256)
	if err != nil {
		return nil, fmt.Errorf("%w: bad envelope spki hex: %v", ErrSPKIMismatch, err)
	}
	if !equalBytes(envelopeSPKI, in.LiveTLSSPKI) {
		return nil, fmt.Errorf("%w: envelope=%x live=%x", ErrSPKIMismatch, envelopeSPKI, in.LiveTLSSPKI)
	}

	return &VerifiedTuple{
		TLSSPKISha256:       in.Envelope.TLSSPKISha256,
		Measurement:         measurementHex,
		WorkloadIdentityTag: in.Envelope.WorkloadIdentityTag,
		BundleVersion:       bundle.Version,
		BundleValidUntil:    validUntil,
		WorkloadManifest:    manifest,
	}, nil
}

func workloadManifestVerificationKey(bundle *TrustBundle, releaseRoot ed25519.PublicKey) (ed25519.PublicKey, error) {
	if bundle.DelegatedKeys == nil || bundle.DelegatedKeys.WorkloadManifest == nil {
		return releaseRoot, nil
	}

	dk := bundle.DelegatedKeys.WorkloadManifest
	if dk.Alg != "" && dk.Alg != "EdDSA" {
		return nil, fmt.Errorf("%w: delegated workload_manifest alg=%q (only EdDSA supported)", ErrUnsupportedJWSAlgo, dk.Alg)
	}
	raw, err := hex.DecodeString(dk.RawPubkeyHex)
	if err != nil {
		return nil, fmt.Errorf("%w: delegated workload_manifest raw_pubkey_hex: %v", ErrWorkloadManifestMalformed, err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: delegated workload_manifest raw_pubkey_hex wrong size: %d", ErrWorkloadManifestMalformed, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

func computeExpectedReportData(spkiHex, tagHex string) ([]byte, error) {
	spki, err := hex.DecodeString(spkiHex)
	if err != nil {
		return nil, fmt.Errorf("decode spki: %w", err)
	}
	if len(spki) != 32 {
		return nil, fmt.Errorf("spki must be 32 bytes, got %d", len(spki))
	}
	tag, err := hex.DecodeString(tagHex)
	if err != nil {
		return nil, fmt.Errorf("decode tag: %w", err)
	}
	if len(tag) != 32 {
		return nil, fmt.Errorf("tag must be 32 bytes, got %d", len(tag))
	}
	h := sha256.New()
	h.Write(spki)
	h.Write(tag)
	return h.Sum(nil), nil
}

// jwsSigTransformSHA256 names the only sigtransform this verifier
// understands. See decodeAndCheckJWSHeader and the spec note on
// YubiKey PIV Ed25519 input-size constraints.
const jwsSigTransformSHA256 = "sha256"

// knownJWSCritParams whitelists protected-header parameter names this
// verifier knows how to honour when listed in `crit` (RFC 7515
// §4.1.11). Any name in `crit` not in this set MUST cause the JWS to
// be rejected, per RFC 7515.
var knownJWSCritParams = map[string]bool{
	"tresor_sigtransform": true,
}

// jwsHeader holds the protected-header fields this verifier inspects.
// Unknown fields are ignored unless they appear in Crit.
type jwsHeader struct {
	Alg               string   `json:"alg"`
	Crit              []string `json:"crit,omitempty"`
	TresorSigTransform string  `json:"tresor_sigtransform,omitempty"`
}

// jwsSigningInput parses + validates the protected header of a JWS
// compact serialization and returns the bytes that the signer's key
// actually signed.
//
// For standard EdDSA JWS the signed bytes are `headerB64 + "." +
// payloadB64` directly. For YubiKey-signed bundles the protected
// header carries `crit: ["tresor_sigtransform"]` and
// `tresor_sigtransform: "sha256"`, in which case the signed bytes are
// SHA-256 of the standard signing input (32 bytes) — necessary to fit
// inside the YubiKey PIV Ed25519 input-size cap. See spec §8.
//
// `parseErr` and `algErr` let the bundle/manifest paths return their
// own typed errors (ErrJWSParse vs ErrWorkloadManifestMalformed, etc.)
// while sharing the parse logic.
func jwsSigningInput(headerB64, payloadB64 string, parseErr, algErr error) ([]byte, error) {
	headerJSON, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return nil, fmt.Errorf("%w: header base64: %v", parseErr, err)
	}
	var header jwsHeader
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("%w: header json: %v", parseErr, err)
	}
	if header.Alg != "EdDSA" {
		return nil, fmt.Errorf("%w: alg=%q", algErr, header.Alg)
	}
	// RFC 7515 §4.1.11: every name in `crit` MUST be present as a key
	// in the protected header AND MUST be understood by the verifier.
	var headerKeys map[string]json.RawMessage
	if len(header.Crit) > 0 {
		if err := json.Unmarshal(headerJSON, &headerKeys); err != nil {
			return nil, fmt.Errorf("%w: header json (crit): %v", parseErr, err)
		}
	}
	for _, name := range header.Crit {
		if !knownJWSCritParams[name] {
			return nil, fmt.Errorf("%w: unknown JWS crit parameter %q", parseErr, name)
		}
		if _, ok := headerKeys[name]; !ok {
			return nil, fmt.Errorf("%w: crit names %q but header has no such field", parseErr, name)
		}
	}

	input := []byte(headerB64 + "." + payloadB64)
	if header.TresorSigTransform == "" {
		return input, nil
	}
	// If the producer set tresor_sigtransform, it MUST also list it in
	// crit — otherwise a stripped-crit attacker could downgrade us.
	critHasTransform := false
	for _, name := range header.Crit {
		if name == "tresor_sigtransform" {
			critHasTransform = true
			break
		}
	}
	if !critHasTransform {
		return nil, fmt.Errorf("%w: tresor_sigtransform set but not listed in crit", parseErr)
	}
	switch header.TresorSigTransform {
	case jwsSigTransformSHA256:
		digest := sha256.Sum256(input)
		return digest[:], nil
	default:
		return nil, fmt.Errorf("%w: unsupported tresor_sigtransform %q", parseErr, header.TresorSigTransform)
	}
}

// verifyBundleJWS verifies an EdDSA/Ed25519 JWS compact serialization and
// returns the decoded payload.
func verifyBundleJWS(jws string, pub ed25519.PublicKey) (*TrustBundle, error) {
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 dot-separated parts, got %d", ErrJWSParse, len(parts))
	}
	headerB64, payloadB64, sigB64 := parts[0], parts[1], parts[2]

	signingInput, err := jwsSigningInput(headerB64, payloadB64, ErrJWSParse, ErrUnsupportedJWSAlgo)
	if err != nil {
		return nil, err
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("%w: sig base64: %v", ErrJWSParse, err)
	}

	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: release-root key wrong size: %d", ErrBundleSignature, len(pub))
	}
	if !ed25519.Verify(pub, signingInput, sig) {
		return nil, ErrBundleSignature
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("%w: payload base64: %v", ErrJWSParse, err)
	}
	var bundle TrustBundle
	if err := json.Unmarshal(payloadJSON, &bundle); err != nil {
		return nil, fmt.Errorf("%w: payload json: %v", ErrJWSParse, err)
	}
	return &bundle, nil
}

// verifyWorkloadIdentityManifest verifies the workload-identity JWS under
// the release-root key, checks the tag binding, and checks the workload
// claim. Mirrors spec workload-bound-attestation §6 steps 7 / 7a / 7b.
//
// The JWS uses EdDSA, same as the trust bundle, but emits its own error
// class on signature failure so callers can distinguish the two.
func verifyWorkloadIdentityManifest(jws, tagHex, envelopeWorkload string, pub ed25519.PublicKey) (WorkloadManifest, error) {
	var empty WorkloadManifest
	parts := strings.Split(strings.TrimSpace(jws), ".")
	if len(parts) != 3 {
		return empty, fmt.Errorf("%w: expected 3 dot-separated parts, got %d", ErrWorkloadManifestMalformed, len(parts))
	}
	headerB64, payloadB64, sigB64 := parts[0], parts[1], parts[2]

	signingInput, err := jwsSigningInput(headerB64, payloadB64, ErrWorkloadManifestMalformed, ErrWorkloadManifestMalformed)
	if err != nil {
		return empty, err
	}

	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return empty, fmt.Errorf("%w: sig base64: %v", ErrWorkloadManifestMalformed, err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return empty, fmt.Errorf("%w: release-root key wrong size: %d", ErrWorkloadManifestSignatureInvalid, len(pub))
	}
	if !ed25519.Verify(pub, signingInput, sig) {
		return empty, ErrWorkloadManifestSignatureInvalid
	}

	// Step 7a: SHA-256(jws bytes) must equal the envelope's tag.
	gotTag := sha256.Sum256([]byte(jws))
	wantTag, err := hex.DecodeString(tagHex)
	if err != nil {
		return empty, fmt.Errorf("%w: tag hex: %v", ErrWorkloadManifestTagMismatch, err)
	}
	if !equalBytes(gotTag[:], wantTag) {
		return empty, fmt.Errorf("%w: sha256(jws)=%x tag=%x", ErrWorkloadManifestTagMismatch, gotTag[:], wantTag)
	}

	payloadJSON, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return empty, fmt.Errorf("%w: payload base64: %v", ErrWorkloadManifestMalformed, err)
	}
	var manifest WorkloadManifest
	if err := json.Unmarshal(payloadJSON, &manifest); err != nil {
		return empty, fmt.Errorf("%w: payload json: %v", ErrWorkloadManifestMalformed, err)
	}
	if manifest.Schema != WorkloadManifestSchemaV1 {
		return empty, fmt.Errorf("%w: manifest schema=%q want=%q", ErrSchemaMismatch, manifest.Schema, WorkloadManifestSchemaV1)
	}

	// Step 7b: workload claim must match the envelope's workload claim.
	if manifest.Workload != envelopeWorkload {
		return empty, fmt.Errorf("%w: manifest=%q envelope=%q", ErrWorkloadManifestMismatch, manifest.Workload, envelopeWorkload)
	}
	return manifest, nil
}

func containsFold(haystack []string, needle string) bool {
	n := strings.ToLower(needle)
	for _, h := range haystack {
		if strings.ToLower(h) == n {
			return true
		}
	}
	return false
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// verifyVCEKChainAndReport parses the VCEK chain PEM, verifies it up to the
// AMD root CA carried in the trust bundle, and verifies the SNP report's
// ECDSA signature against the VCEK leaf.
//
// The chain PEM is a concatenation of (in any order) VCEK / ASK / ARK
// certificates. The leaf is identified as the certificate that is not the
// issuer of any other in the bundle.
func verifyVCEKChainAndReport(snpReport []byte, chainPEM, amdRootPEM string, now time.Time) error {
	if amdRootPEM == "" {
		return ErrAMDRootMissing
	}
	if chainPEM == "" {
		return fmt.Errorf("%w: envelope missing vcek_chain_pem", ErrVCEKChainInvalid)
	}

	chain, err := parsePEMCerts(chainPEM)
	if err != nil {
		return fmt.Errorf("%w: chain pem: %v", ErrVCEKChainInvalid, err)
	}
	if len(chain) == 0 {
		return fmt.Errorf("%w: empty chain", ErrVCEKChainInvalid)
	}
	rootCerts, err := parsePEMCerts(amdRootPEM)
	if err != nil {
		return fmt.Errorf("%w: amd root pem: %v", ErrVCEKChainInvalid, err)
	}
	if len(rootCerts) == 0 {
		return fmt.Errorf("%w: amd root pem contained no certificates", ErrVCEKChainInvalid)
	}

	leaf := pickLeaf(chain)
	if leaf == nil {
		return fmt.Errorf("%w: no leaf in chain (is the chain a cycle?)", ErrVCEKChainInvalid)
	}

	roots := x509.NewCertPool()
	for _, c := range rootCerts {
		roots.AddCert(c)
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain {
		if c == leaf {
			continue
		}
		intermediates.AddCert(c)
	}

	// AMD VCEK certificates use signature algorithms the Go x509 package
	// recognises (RSASSA-PSS / ECDSA). We trust whatever the bundle's
	// AMD root says; we do NOT walk to the system trust store.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		// VCEK is not a TLS server cert; clear extended key usage check.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrVCEKChainInvalid, err)
	}

	// Verify the SNP report's ECDSA signature against the VCEK public key.
	if err := sevverify.SnpReportSignature(snpReport, leaf); err != nil {
		return fmt.Errorf("%w: %v", ErrSNPReportSignature, err)
	}
	return nil
}

func parsePEMCerts(pemData string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(pemData)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse cert: %w", err)
		}
		out = append(out, c)
	}
	return out, nil
}

// pickLeaf returns the cert in chain that is not the issuer of any other
// cert in chain (i.e. is not signed-by anybody listed). If multiple match
// (malformed chain) or none match, returns nil.
func pickLeaf(chain []*x509.Certificate) *x509.Certificate {
	isIssuer := make(map[string]bool, len(chain))
	for _, c := range chain {
		for _, other := range chain {
			if other == c {
				continue
			}
			// other is signed by c iff other.Issuer == c.Subject (and
			// signature verifies, but the chain.Verify will catch that).
			if string(other.RawIssuer) == string(c.RawSubject) {
				isIssuer[string(c.RawSubject)] = true
				break
			}
		}
	}
	var leaf *x509.Certificate
	for _, c := range chain {
		if !isIssuer[string(c.RawSubject)] {
			if leaf != nil {
				return nil // ambiguous
			}
			leaf = c
		}
	}
	return leaf
}
