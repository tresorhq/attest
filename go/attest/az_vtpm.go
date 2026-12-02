package attest

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// VerifyEnvelopeJSON dispatches on the envelope's "schema" field and
// invokes Verify or VerifyAzVTPM as appropriate. Use this when you want a
// single entry point regardless of which profile the workload chose.
//
// Returns ErrSchemaMismatch for any unknown schema string.
func VerifyEnvelopeJSON(envelope []byte, bundleJWS string, releaseRootPub ed25519.PublicKey, liveTLSSPKI []byte) (*VerifiedTuple, error) {
	var probe struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(envelope, &probe); err != nil {
		return nil, fmt.Errorf("%w: envelope json: %v", ErrSchemaMismatch, err)
	}
	switch probe.Schema {
	case SchemaV1:
		var env Envelope
		if err := json.Unmarshal(envelope, &env); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSchemaMismatch, err)
		}
		return Verify(Inputs{Envelope: env, BundleJWS: bundleJWS, ReleaseRootPubKey: releaseRootPub, LiveTLSSPKI: liveTLSSPKI})
	case SchemaV1AzVTPM:
		var env EnvelopeAzVTPM
		if err := json.Unmarshal(envelope, &env); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSchemaMismatch, err)
		}
		return VerifyAzVTPM(InputsAzVTPM{Envelope: env, BundleJWS: bundleJWS, ReleaseRootPubKey: releaseRootPub, LiveTLSSPKI: liveTLSSPKI})
	default:
		return nil, fmt.Errorf("%w: unknown schema %q (supported: %q, %q)",
			ErrSchemaMismatch, probe.Schema, SchemaV1, SchemaV1AzVTPM)
	}
}

// SchemaV1AzVTPM is the envelope schema for the Azure HCL vTPM profile.
// See docs/specs/proposed/azure-vtpm-attestation.md.
const SchemaV1AzVTPM = "tresor.attestation/v1.az-snp-vtpm"

// AzVTPMQuote is the tpm_quote sub-document of the v1.az-snp-vtpm envelope.
type AzVTPMQuote struct {
	MessageB64    string   `json:"message_b64"`
	SignatureB64  string   `json:"signature_b64"`
	PCRsSHA256Hex []string `json:"pcrs_sha256_hex"`
}

// EnvelopeAzVTPM is the JSON returned by GET /attestation when the workload
// runs on an Azure SEV-SNP CVM (router pod's ATTESTATION_BACKEND=az-snp-vtpm).
//
// AKPubB64 is optional and informational — the verifier authoritatively
// extracts the AK public key from the HCL report's runtime_data field,
// because that path is the one that's cryptographically anchored in
// SNP REPORT_DATA. Treat AKPubB64 as a hint only.
type EnvelopeAzVTPM struct {
	Schema                      string      `json:"schema"`
	Workload                    string      `json:"workload"`
	HCLReportB64                string      `json:"hcl_report_b64"`
	TPMQuote                    AzVTPMQuote `json:"tpm_quote"`
	AKPubB64                    string      `json:"ak_pub_b64,omitempty"`
	VCEKChainPEM                string      `json:"vcek_chain_pem"`
	TLSSPKISha256               string      `json:"tls_spki_sha256"`
	WorkloadIdentityTag         string      `json:"workload_identity_tag"`
	WorkloadIdentityManifestJWS string      `json:"workload_identity_manifest_jws"`
	TrustBundleURL              string      `json:"trust_bundle_url"`
	IssuedAt                    string      `json:"issued_at"`
	MaxAgeSeconds               int         `json:"max_age_seconds"`
}

// Sentinel errors specific to the az-snp-vtpm profile. These are in
// addition to the existing Err* values in attest.go.
var (
	ErrHCLReportMalformed              = errors.New("attest: HCL report malformed")
	ErrAKBindingMismatch               = errors.New("attest: SNP REPORT_DATA does not bind runtime_data (AK chain broken)")
	ErrRuntimeDataMalformed            = errors.New("attest: HCL runtime_data JSON malformed or missing AK")
	ErrTPMQuoteMalformed               = errors.New("attest: TPM2 quote (TPMS_ATTEST) malformed")
	ErrTPMQuoteQualifyingDataMismatch  = errors.New("attest: TPM2 quote qualifyingData != SHA-256(spki || tag)")
	ErrTPMQuotePCRDigestMismatch       = errors.New("attest: TPM2 quote PCR digest does not match envelope PCRs")
	ErrTPMQuotePCRPolicyMismatch       = errors.New("attest: quoted PCRs not approved by trust bundle allowed_vtpm_pcrs")
	ErrTPMQuoteSignatureInvalid        = errors.New("attest: TPM2 quote RSA signature invalid")
)

// InputsAzVTPM is the input bundle for VerifyAzVTPM. Mirrors Inputs but
// carries the az-snp-vtpm envelope.
type InputsAzVTPM struct {
	Envelope          EnvelopeAzVTPM
	BundleJWS         string
	ReleaseRootPubKey ed25519.PublicKey
	LiveTLSSPKI       []byte
	Now               time.Time

	SkipChainVerify bool
}

// VerifyAzVTPM runs the verification algorithm described in
// docs/specs/proposed/azure-vtpm-attestation.md §6.
//
// Steps:
//  1. Decode HCL report; extract SNP report (offset 32, 1184 bytes) and
//     runtime_data (after VarData header).
//  2. Verify VCEK chain to AMD root (trust bundle) and SNP report signature.
//  3. Extract AK from runtime_data (JSON `keys` JWK with kid="HCLAkPub").
//  4. Verify SNP REPORT_DATA[0:32] == SHA-256(runtime_data_bytes). This
//     anchors the AK to AMD silicon.
//  5. Decode TPMS_ATTEST quote message; assert qualifyingData ==
//     SHA-256(spki || tag).
//  6. Verify PCR digest in TPMS_ATTEST matches SHA-256(concat(envelope PCRs)).
//  7. Verify RSA-SSA SHA-256 signature over TPMS_ATTEST under AK.
//  8. (After) Allowlists, TCB floor, workload-identity manifest, live
//     TLS SPKI binding (shared with v1).
func VerifyAzVTPM(in InputsAzVTPM) (*VerifiedTuple, error) {
	if in.Envelope.Schema != SchemaV1AzVTPM {
		return nil, fmt.Errorf("%w: envelope schema=%q want=%q", ErrSchemaMismatch, in.Envelope.Schema, SchemaV1AzVTPM)
	}
	bundle, validUntil, err := verifyBundleAndExpiry(in.BundleJWS, in.ReleaseRootPubKey, in.Now)
	if err != nil {
		return nil, err
	}

	// 1. Decode HCL report.
	hclReport, err := base64.StdEncoding.DecodeString(in.Envelope.HCLReportB64)
	if err != nil {
		hclReport, err = base64.RawURLEncoding.DecodeString(in.Envelope.HCLReportB64)
		if err != nil {
			return nil, fmt.Errorf("%w: hcl_report_b64: %v", ErrHCLReportMalformed, err)
		}
	}
	snpReport, runtimeData, err := splitHCLReport(hclReport)
	if err != nil {
		return nil, err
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

	// 2. VCEK chain + SNP report signature.
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !in.SkipChainVerify {
		if err := verifyVCEKChainAndReport(snpReport, in.Envelope.VCEKChainPEM, bundle.AMDRootCAPEM, now); err != nil {
			return nil, err
		}
	}

	// 3. Extract AK from runtime_data.
	akPub, err := extractAKFromRuntimeData(runtimeData)
	if err != nil {
		return nil, err
	}

	// 4. REPORT_DATA[0:32] == SHA-256(runtime_data_bytes).
	rdHash := sha256.Sum256(runtimeData)
	if !equalBytes(reportData[:32], rdHash[:]) {
		return nil, fmt.Errorf("%w: report_data[0:32]=%x sha256(runtime_data)=%x",
			ErrAKBindingMismatch, reportData[:32], rdHash[:])
	}

	// 5. Decode TPMS_ATTEST and check qualifyingData binding.
	quoteMsg, err := base64.StdEncoding.DecodeString(in.Envelope.TPMQuote.MessageB64)
	if err != nil {
		quoteMsg, err = base64.RawURLEncoding.DecodeString(in.Envelope.TPMQuote.MessageB64)
		if err != nil {
			return nil, fmt.Errorf("%w: message_b64: %v", ErrTPMQuoteMalformed, err)
		}
	}
	attest, err := parseTPMSAttest(quoteMsg)
	if err != nil {
		return nil, err
	}
	expectedQD, err := computeExpectedReportData(in.Envelope.TLSSPKISha256, in.Envelope.WorkloadIdentityTag)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTPMQuoteQualifyingDataMismatch, err)
	}
	if !equalBytes(attest.ExtraData, expectedQD) {
		return nil, fmt.Errorf("%w: quote.extraData=%x expected=%x",
			ErrTPMQuoteQualifyingDataMismatch, attest.ExtraData, expectedQD)
	}

	// 6. PCR digest binding.
	if err := verifyPCRDigest(attest.PCRDigest, in.Envelope.TPMQuote.PCRsSHA256Hex); err != nil {
		return nil, err
	}

	// 7. RSA-SSA SHA-256 signature over TPMS_ATTEST bytes.
	quoteSig, err := base64.StdEncoding.DecodeString(in.Envelope.TPMQuote.SignatureB64)
	if err != nil {
		quoteSig, err = base64.RawURLEncoding.DecodeString(in.Envelope.TPMQuote.SignatureB64)
		if err != nil {
			return nil, fmt.Errorf("%w: signature_b64: %v", ErrTPMQuoteMalformed, err)
		}
	}
	digest := sha256.Sum256(quoteMsg)
	if err := rsa.VerifyPKCS1v15(akPub, crypto.SHA256, digest[:], quoteSig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTPMQuoteSignatureInvalid, err)
	}

	// 8. Allowlists / TCB / workload manifest / live SPKI.
	if !containsFold(bundle.AllowedHWMeasurements, measurementHex) {
		return nil, fmt.Errorf("%w: measurement=%s allowed=%v", ErrMeasurementNotAllowed, measurementHex, bundle.AllowedHWMeasurements)
	}
	if !containsFold(bundle.AllowedWorkloadIdentityTags, in.Envelope.WorkloadIdentityTag) {
		return nil, fmt.Errorf("%w: tag=%s allowed=%v", ErrIdentityTagNotAllowed, in.Envelope.WorkloadIdentityTag, bundle.AllowedWorkloadIdentityTags)
	}
	if tcb.BootLoader < bundle.MinTCB.BootLoader || tcb.SNP < bundle.MinTCB.SNP || tcb.Microcode < bundle.MinTCB.Microcode {
		return nil, fmt.Errorf("%w: have %d/%d/%d want %d/%d/%d",
			ErrTCBBelowFloor, tcb.BootLoader, tcb.SNP, tcb.Microcode,
			bundle.MinTCB.BootLoader, bundle.MinTCB.SNP, bundle.MinTCB.Microcode)
	}
	if err := verifyPCRPolicy(bundle.AllowedVTPMPCRs, attest.PCRIndices, in.Envelope.TPMQuote.PCRsSHA256Hex); err != nil {
		return nil, err
	}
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

// splitHCLReport parses an Azure HCL report and returns (snp_report,
// runtime_data_bytes). The real on-wire HCL layout (as emitted by the
// Azure HCL/TVM driver) is:
//
//	[0:4]      magic "HCLA"
//	[4:8]      version (=1)
//	[8:12]     report_size (total)
//	[12:16]    report_type (=2 for SNP)
//	[16:32]    reserved
//	[32:32+1184]   SNP attestation report
//	[1216:1228]    OuterVarHeader { data_size: u32, version: u32, type: u32 }
//	[1228:1228+data_size]  variable-data payload, a sequence of TLV
//	                       entries: { entry_type: u32, entry_size: u32,
//	                       entry_bytes: entry_size }.
//
// We look for the first entry whose payload is the runtime_data JSON.
// In the wild, that entry is always first and starts with `{`.
func splitHCLReport(hcl []byte) (snpReport, runtimeData []byte, err error) {
	const snpSize = 1184
	const headerSize = 32
	const outerVarHeaderSize = 12
	const innerTLVHeaderSize = 8
	if len(hcl) < headerSize+snpSize+outerVarHeaderSize+innerTLVHeaderSize {
		return nil, nil, fmt.Errorf("%w: too short (%d bytes)", ErrHCLReportMalformed, len(hcl))
	}
	if string(hcl[:4]) != "HCLA" {
		return nil, nil, fmt.Errorf("%w: magic=%q want HCLA", ErrHCLReportMalformed, hcl[:4])
	}
	if rt := binary.LittleEndian.Uint32(hcl[12:16]); rt != 2 {
		return nil, nil, fmt.Errorf("%w: report_type=%d want 2 (SNP)", ErrHCLReportMalformed, rt)
	}
	snpReport = hcl[headerSize : headerSize+snpSize]
	varOff := headerSize + snpSize
	outerSize := binary.LittleEndian.Uint32(hcl[varOff : varOff+4])
	if outerSize < innerTLVHeaderSize || int(outerSize) > len(hcl)-varOff-outerVarHeaderSize {
		return nil, nil, fmt.Errorf("%w: bad outer var-data size %d", ErrHCLReportMalformed, outerSize)
	}
	payload := hcl[varOff+outerVarHeaderSize : varOff+outerVarHeaderSize+int(outerSize)]
	// Scan TLV entries; pick the first whose body starts with '{' (JSON).
	for off := 0; off+innerTLVHeaderSize <= len(payload); {
		entrySize := binary.LittleEndian.Uint32(payload[off+4 : off+8])
		bodyStart := off + innerTLVHeaderSize
		bodyEnd := bodyStart + int(entrySize)
		if entrySize == 0 || bodyEnd > len(payload) {
			return nil, nil, fmt.Errorf("%w: bad TLV entry_size=%d at off=%d (payload=%d)", ErrHCLReportMalformed, entrySize, off, len(payload))
		}
		body := payload[bodyStart:bodyEnd]
		if len(body) > 0 && body[0] == '{' {
			return snpReport, body, nil
		}
		off = bodyEnd
	}
	return nil, nil, fmt.Errorf("%w: no JSON runtime_data TLV entry found", ErrHCLReportMalformed)
}

// extractAKFromRuntimeData parses the runtime_data JSON and returns the
// Azure HCL AK as an *rsa.PublicKey.
//
// runtime_data shape (Azure HCL):
//
//	{"keys":[{"kty":"RSA","kid":"HCLAkPub","e":"AQAB","n":"...base64url..."}, ...]}
func extractAKFromRuntimeData(runtimeData []byte) (*rsa.PublicKey, error) {
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(runtimeData, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRuntimeDataMalformed, err)
	}
	for _, k := range doc.Keys {
		if k.Kid != "HCLAkPub" || k.Kty != "RSA" {
			continue
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			// tolerate padded base64
			nBytes, err = base64.URLEncoding.DecodeString(k.N)
			if err != nil {
				return nil, fmt.Errorf("%w: ak modulus base64: %v", ErrRuntimeDataMalformed, err)
			}
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			eBytes, err = base64.URLEncoding.DecodeString(k.E)
			if err != nil {
				return nil, fmt.Errorf("%w: ak exponent base64: %v", ErrRuntimeDataMalformed, err)
			}
		}
		if len(nBytes) == 0 || len(eBytes) == 0 {
			return nil, fmt.Errorf("%w: empty AK n/e", ErrRuntimeDataMalformed)
		}
		n := new(big.Int).SetBytes(nBytes)
		// Big-endian exponent.
		eInt := 0
		for _, b := range eBytes {
			eInt = (eInt << 8) | int(b)
		}
		if eInt <= 0 {
			return nil, fmt.Errorf("%w: bad AK exponent %d", ErrRuntimeDataMalformed, eInt)
		}
		return &rsa.PublicKey{N: n, E: eInt}, nil
	}
	return nil, fmt.Errorf("%w: no AK with kid=HCLAkPub", ErrRuntimeDataMalformed)
}

// tpmsAttest is the relevant subset of TPMS_ATTEST we need for binding
// checks. Only quote-type attestations (type=TPM_ST_ATTEST_QUOTE) are
// supported.
type tpmsAttest struct {
	ExtraData  []byte // qualifyingData passed to TPM2_Quote
	PCRDigest  []byte // sha256 over concatenated PCR values
	PCRIndices []int  // signed PCR selection, ascending
}

// parseTPMSAttest decodes TPMS_ATTEST wire format (no TPM2B size prefix).
//
// Layout (TCG TPM 2.0 Library Part 2):
//
//	magic         uint32     0xff544347 "\xffTCG"
//	type          uint16     0x8018 = TPM_ST_ATTEST_QUOTE
//	qualifiedSigner TPM2B_NAME    (uint16 size + bytes)
//	extraData     TPM2B_DATA      (uint16 size + bytes)
//	clockInfo     TPMS_CLOCK_INFO (8 + 4 + 4 + 1 = 17 bytes)
//	firmwareVersion uint64
//	attested      TPMU_ATTEST     (for QUOTE: TPMS_QUOTE_INFO):
//	    pcrSelect TPML_PCR_SELECTION (uint32 count + N TPMS_PCR_SELECTIONs)
//	      each TPMS_PCR_SELECTION: uint16 hash + uint8 sizeOfSelect + bytes
//	    pcrDigest TPM2B_DIGEST     (uint16 size + bytes)
func parseTPMSAttest(buf []byte) (*tpmsAttest, error) {
	r := &tpmReader{buf: buf}
	magic, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("%w: magic: %v", ErrTPMQuoteMalformed, err)
	}
	if magic != 0xff544347 {
		return nil, fmt.Errorf("%w: bad magic 0x%08x (want 0xff544347)", ErrTPMQuoteMalformed, magic)
	}
	typ, err := r.u16()
	if err != nil {
		return nil, fmt.Errorf("%w: type: %v", ErrTPMQuoteMalformed, err)
	}
	if typ != 0x8018 {
		return nil, fmt.Errorf("%w: type 0x%04x (want 0x8018 TPM_ST_ATTEST_QUOTE)", ErrTPMQuoteMalformed, typ)
	}
	if _, err := r.tpm2b(); err != nil { // qualifiedSigner
		return nil, fmt.Errorf("%w: qualifiedSigner: %v", ErrTPMQuoteMalformed, err)
	}
	extraData, err := r.tpm2b()
	if err != nil {
		return nil, fmt.Errorf("%w: extraData: %v", ErrTPMQuoteMalformed, err)
	}
	if err := r.skip(17); err != nil { // clockInfo
		return nil, fmt.Errorf("%w: clockInfo: %v", ErrTPMQuoteMalformed, err)
	}
	if _, err := r.u64(); err != nil { // firmwareVersion
		return nil, fmt.Errorf("%w: firmwareVersion: %v", ErrTPMQuoteMalformed, err)
	}
	// pcrSelect TPML_PCR_SELECTION
	count, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("%w: pcrSelect count: %v", ErrTPMQuoteMalformed, err)
	}
	hash, err := r.u16()
	if err != nil {
		return nil, fmt.Errorf("%w: pcrSelect hash: %v", ErrTPMQuoteMalformed, err)
	}
	size, err := r.u8()
	if err != nil {
		return nil, fmt.Errorf("%w: pcrSelect size: %v", ErrTPMQuoteMalformed, err)
	}
	if count != 1 || hash != 0x000b || size != 3 {
		return nil, fmt.Errorf("%w: expected one SHA-256 PCR bank with 24-bit selection", ErrTPMQuoteMalformed)
	}
	if err := r.skip(3); err != nil {
		return nil, fmt.Errorf("%w: pcrSelect mask: %v", ErrTPMQuoteMalformed, err)
	}
	mask := r.buf[r.pos-3 : r.pos]
	var pcrIndices []int
	for i := 0; i < 24; i++ {
		if mask[i>>3]&(1<<(i%8)) != 0 {
			pcrIndices = append(pcrIndices, i)
		}
	}
	pcrDigest, err := r.tpm2b()
	if err != nil {
		return nil, fmt.Errorf("%w: pcrDigest: %v", ErrTPMQuoteMalformed, err)
	}
	return &tpmsAttest{ExtraData: extraData, PCRDigest: pcrDigest, PCRIndices: pcrIndices}, nil
}

// verifyPCRPolicy requires the bundle to approve exactly the PCRs the TPM
// signed. The quote proves which PCR values the vTPM holds, not that they are
// acceptable: that is the bundle's decision.
func verifyPCRPolicy(policy map[string][]string, indices []int, pcrsHex []string) error {
	if len(policy) == 0 {
		return fmt.Errorf("%w: trust bundle carries no allowed_vtpm_pcrs", ErrTPMQuotePCRPolicyMismatch)
	}
	// The Python and Node verifiers refuse a malformed policy outright; one
	// approved value next to a malformed one must not pass here either.
	for index, values := range policy {
		n, err := strconv.Atoi(index)
		if err != nil || n < 0 || n > 23 || strconv.Itoa(n) != index || len(values) == 0 {
			return fmt.Errorf("%w: allowed_vtpm_pcrs[%q] is not a PCR index 0..23 with values", ErrTPMQuotePCRPolicyMismatch, index)
		}
		for _, v := range values {
			if raw, err := hex.DecodeString(v); err != nil || len(raw) != sha256.Size || strings.ToLower(v) != v {
				return fmt.Errorf("%w: allowed_vtpm_pcrs[%s] holds a value that is not lowercase SHA-256 hex", ErrTPMQuotePCRPolicyMismatch, index)
			}
		}
	}
	if len(indices) != len(pcrsHex) || len(policy) != len(indices) {
		return fmt.Errorf("%w: policy pins %d PCRs, quote selects %d, envelope carries %d",
			ErrTPMQuotePCRPolicyMismatch, len(policy), len(indices), len(pcrsHex))
	}
	for i, index := range indices {
		allowed, ok := policy[strconv.Itoa(index)]
		if !ok {
			return fmt.Errorf("%w: PCR%d quoted but not pinned", ErrTPMQuotePCRPolicyMismatch, index)
		}
		if !containsFold(allowed, pcrsHex[i]) {
			return fmt.Errorf("%w: PCR%d=%s not approved", ErrTPMQuotePCRPolicyMismatch, index, pcrsHex[i])
		}
	}
	return nil
}

// tpmReader is a minimal big-endian byte reader for TPM wire structures.
type tpmReader struct {
	buf []byte
	pos int
}

func (r *tpmReader) u8() (uint8, error) {
	if r.pos+1 > len(r.buf) {
		return 0, errors.New("short read u8")
	}
	v := r.buf[r.pos]
	r.pos++
	return v, nil
}
func (r *tpmReader) u16() (uint16, error) {
	if r.pos+2 > len(r.buf) {
		return 0, errors.New("short read u16")
	}
	v := binary.BigEndian.Uint16(r.buf[r.pos : r.pos+2])
	r.pos += 2
	return v, nil
}
func (r *tpmReader) u32() (uint32, error) {
	if r.pos+4 > len(r.buf) {
		return 0, errors.New("short read u32")
	}
	v := binary.BigEndian.Uint32(r.buf[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}
func (r *tpmReader) u64() (uint64, error) {
	if r.pos+8 > len(r.buf) {
		return 0, errors.New("short read u64")
	}
	v := binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}
func (r *tpmReader) skip(n int) error {
	if r.pos+n > len(r.buf) {
		return errors.New("short skip")
	}
	r.pos += n
	return nil
}
func (r *tpmReader) tpm2b() ([]byte, error) {
	size, err := r.u16()
	if err != nil {
		return nil, err
	}
	if r.pos+int(size) > len(r.buf) {
		return nil, errors.New("short read tpm2b")
	}
	out := r.buf[r.pos : r.pos+int(size)]
	r.pos += int(size)
	return out, nil
}

// verifyPCRDigest hashes the concatenated envelope PCR values (decoded from
// hex, in the order they appear) and compares to the digest the TPM signed.
func verifyPCRDigest(want []byte, pcrsHex []string) error {
	h := sha256.New()
	for i, p := range pcrsHex {
		raw, err := hex.DecodeString(p)
		if err != nil {
			return fmt.Errorf("%w: pcr[%d] hex: %v", ErrTPMQuotePCRDigestMismatch, i, err)
		}
		h.Write(raw)
	}
	got := h.Sum(nil)
	if !equalBytes(got, want) {
		return fmt.Errorf("%w: tpm=%x sha256(pcrs)=%x", ErrTPMQuotePCRDigestMismatch, want, got)
	}
	return nil
}

// verifyBundleAndExpiry runs the JWS+expiry checks shared between Verify
// and VerifyAzVTPM. Returns the parsed bundle and validUntil time.
func verifyBundleAndExpiry(bundleJWS string, releaseRootPub ed25519.PublicKey, nowOverride time.Time) (*TrustBundle, time.Time, error) {
	bundle, err := verifyBundleJWS(bundleJWS, releaseRootPub)
	if err != nil {
		return nil, time.Time{}, err
	}
	if bundle.Schema != TrustBundleSchemaV1 {
		return nil, time.Time{}, fmt.Errorf("%w: bundle schema=%q want=%q", ErrSchemaMismatch, bundle.Schema, TrustBundleSchemaV1)
	}
	validUntil, err := time.Parse(time.RFC3339, bundle.ValidUntil)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: bad valid_until: %v", ErrBundleExpired, err)
	}
	now := nowOverride
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.After(validUntil) {
		return nil, time.Time{}, fmt.Errorf("%w: valid_until=%s now=%s", ErrBundleExpired, bundle.ValidUntil, now.Format(time.RFC3339))
	}
	return bundle, validUntil, nil
}
