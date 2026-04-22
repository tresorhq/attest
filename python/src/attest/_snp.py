"""SEV-SNP attestation report parsing and silicon-signed signature check.

The AMD SEV-SNP attestation report (AMD Pub. 56860 §7.3) is a fixed-layout
binary blob ending in an ECDSA-P384 signature over its own first 0x2A0
bytes, made by the platform's VCEK (Versioned Chip Endorsement Key).

This module:

  * extracts the four well-known fields the verifier cares about
    (REPORT_DATA, MEASUREMENT, REPORTED_TCB, signature region)
  * verifies the report's silicon signature against a VCEK leaf
    certificate
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509 import Certificate

from ._errors import SNPParseError, SNPReportSignatureError

# Field offsets per AMD Pub. 56860 §7.3 ATTESTATION_REPORT structure.
_REPORT_DATA_OFFSET = 0x50
_REPORT_DATA_SIZE = 64
_MEASUREMENT_OFFSET = 0x90
_MEASUREMENT_SIZE = 48
_REPORTED_TCB_OFFSET = 0x180

# Signature begins at 0x2A0; everything before is the signed message.
_SIGNATURE_OFFSET = 0x2A0
# AMD's ECDSA-P384 signature representation: each of (R, S) takes 72
# little-endian bytes followed by 56 bytes of zeros (matching the layout
# in google/go-sev-guest/abi).
_ECDSA_RS_SIZE = 72


@dataclass(frozen=True, slots=True)
class ReportedTCB:
    boot_loader: int
    tee: int
    snp: int
    microcode: int


def report_data(report: bytes) -> bytes:
    """Return the 64-byte REPORT_DATA at offset 0x50."""
    end = _REPORT_DATA_OFFSET + _REPORT_DATA_SIZE
    if len(report) < end:
        raise SNPParseError(
            f"SNP report too short for REPORT_DATA: {len(report)} bytes (need {end})"
        )
    return bytes(report[_REPORT_DATA_OFFSET:end])


def measurement(report: bytes) -> str:
    """Return the 48-byte MEASUREMENT at offset 0x90 as lowercase hex."""
    end = _MEASUREMENT_OFFSET + _MEASUREMENT_SIZE
    if len(report) < end:
        raise SNPParseError(
            f"SNP report too short for MEASUREMENT: {len(report)} bytes (need {end})"
        )
    return report[_MEASUREMENT_OFFSET:end].hex()


def reported_tcb(report: bytes) -> ReportedTCB:
    """Decode the 8-byte REPORTED_TCB field at offset 0x180."""
    end = _REPORTED_TCB_OFFSET + 8
    if len(report) < end:
        raise SNPParseError(
            f"SNP report too short for REPORTED_TCB: {len(report)} bytes (need {end})"
        )
    b = report[_REPORTED_TCB_OFFSET:end]
    return ReportedTCB(boot_loader=b[0], tee=b[1], snp=b[6], microcode=b[7])


def verify_report_signature(report: bytes, vcek_leaf: Certificate) -> None:
    """Verify the ECDSA-P384 signature embedded in an SNP report.

    The signed message is ``report[0:0x2A0]``; the signature region
    starts at ``0x2A0`` with R and S each as 72-byte little-endian
    integers padded with zeros.

    Raises:
        SNPParseError: report is too short to contain a signature.
        SNPReportSignatureError: signature does not verify against
            ``vcek_leaf``'s public key, or the leaf is not an
            ECDSA-P384 key.
    """
    if len(report) < _SIGNATURE_OFFSET + 2 * _ECDSA_RS_SIZE:
        raise SNPParseError(
            f"SNP report too short for signature: {len(report)} bytes "
            f"(need {_SIGNATURE_OFFSET + 2 * _ECDSA_RS_SIZE})"
        )

    pubkey = vcek_leaf.public_key()
    if not isinstance(pubkey, ec.EllipticCurvePublicKey) or not isinstance(
        pubkey.curve, ec.SECP384R1
    ):
        raise SNPReportSignatureError(
            f"VCEK leaf is not an ECDSA-P384 key: {type(pubkey).__name__}"
        )

    r_bytes_le = report[_SIGNATURE_OFFSET : _SIGNATURE_OFFSET + _ECDSA_RS_SIZE]
    s_bytes_le = report[
        _SIGNATURE_OFFSET + _ECDSA_RS_SIZE : _SIGNATURE_OFFSET + 2 * _ECDSA_RS_SIZE
    ]
    r_int = int.from_bytes(r_bytes_le, "little")
    s_int = int.from_bytes(s_bytes_le, "little")
    der_sig = encode_dss_signature(r_int, s_int)

    signed_message = bytes(report[:_SIGNATURE_OFFSET])

    try:
        pubkey.verify(der_sig, signed_message, ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as exc:
        raise SNPReportSignatureError("SNP report signature did not verify") from exc


def encode_report_signature(report_body: bytes, r: int, s: int) -> bytes:
    """Test/build helper: produce the AMD-format signature region for a report.

    Inverse of the parser above. Used by tests to forge synthetic reports
    that the verifier can validate end-to-end. ``report_body`` must be
    exactly 0x2A0 bytes (everything that goes into the SHA-384 digest).
    """
    if len(report_body) != _SIGNATURE_OFFSET:
        raise ValueError(
            f"report_body must be {_SIGNATURE_OFFSET} bytes, got {len(report_body)}"
        )
    sig_region = bytearray(512)
    r_le = r.to_bytes(_ECDSA_RS_SIZE, "little")
    s_le = s.to_bytes(_ECDSA_RS_SIZE, "little")
    sig_region[0:_ECDSA_RS_SIZE] = r_le
    sig_region[_ECDSA_RS_SIZE : 2 * _ECDSA_RS_SIZE] = s_le
    return report_body + bytes(sig_region)


__all__ = [
    "ReportedTCB",
    "encode_report_signature",
    "measurement",
    "report_data",
    "reported_tcb",
    "verify_report_signature",
]
