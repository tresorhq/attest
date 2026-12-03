// Package attest — internal SNP report field extractors.
//
// These helpers decode well-known fixed offsets in an AMD SEV-SNP
// attestation report (see AMD Pub. 56860 §7.3, "ATTESTATION_REPORT
// Structure"). They were originally hosted in tresorhq/zero/keys; they
// are inlined here so the verifier package has no dependency on the
// production-side enclave code.

package attest

import (
	"encoding/hex"
	"fmt"
)

const (
	snpReportDataOffset  = 0x50
	snpReportDataSize    = 64
	snpMeasurementOffset = 0x90
	snpMeasurementSize   = 48
	snpReportedTCBOffset = 0x180
)

// SNPReportedTCB carries the four byte-sized TCB versions extracted from
// the REPORTED_TCB field of an SEV-SNP attestation report.
type SNPReportedTCB struct {
	BootLoader uint8
	TEE        uint8
	SNP        uint8
	Microcode  uint8
}

// extractSNPReportData extracts the REPORT_DATA field (64 bytes at 0x50).
func extractSNPReportData(report []byte) ([]byte, error) {
	end := snpReportDataOffset + snpReportDataSize
	if len(report) < end {
		return nil, fmt.Errorf("SNP report too short for REPORT_DATA: %d bytes (need at least %d)", len(report), end)
	}
	out := make([]byte, snpReportDataSize)
	copy(out, report[snpReportDataOffset:end])
	return out, nil
}

// extractSNPReportedTCB decodes the REPORTED_TCB field at 0x180.
func extractSNPReportedTCB(report []byte) (SNPReportedTCB, error) {
	end := snpReportedTCBOffset + 8
	if len(report) < end {
		return SNPReportedTCB{}, fmt.Errorf("SNP report too short for REPORTED_TCB: %d bytes (need at least %d)", len(report), end)
	}
	b := report[snpReportedTCBOffset:end]
	return SNPReportedTCB{
		BootLoader: b[0],
		TEE:        b[1],
		SNP:        b[6],
		Microcode:  b[7],
	}, nil
}

// extractSNPMeasurement extracts the MEASUREMENT field (48 bytes at 0x90)
// and returns it as a lowercase hex string.
func extractSNPMeasurement(report []byte) (string, error) {
	minSize := snpMeasurementOffset + snpMeasurementSize
	if len(report) < minSize {
		return "", fmt.Errorf("SNP report too short: %d bytes (need at least %d)", len(report), minSize)
	}
	m := report[snpMeasurementOffset : snpMeasurementOffset+snpMeasurementSize]
	return hex.EncodeToString(m), nil
}
