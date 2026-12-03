"""Verifier for the ``tresor.attestation/v1.az-snp-vtpm`` envelope.

Mirrors ``attest/go/attest.VerifyAzVTPM``. See
``docs/specs/proposed/azure-vtpm-attestation.md`` for the protocol.
"""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509 import Certificate

from ._bundle import verify_bundle
from ._envelope import ENVELOPE_SCHEMA_V1_AZ_VTPM, EnvelopeAzVTPM
from ._errors import (
    AKBindingMismatchError,
    AMDRootMissingError,
    EnvelopeMalformedError,
    HCLReportMalformedError,
    IdentityTagNotAllowedError,
    MeasurementNotAllowedError,
    ReportDataMismatchError,
    RuntimeDataMalformedError,
    SchemaMismatchError,
    SPKIMismatchError,
    TCBBelowFloorError,
    TPMQuoteMalformedError,
    TPMQuotePCRDigestMismatchError,
    TPMQuotePCRPolicyMismatchError,
    TPMQuoteQualifyingDataMismatchError,
    TPMQuoteSignatureInvalidError,
    VCEKChainInvalidError,
)
from ._manifest import resolve_manifest_pubkey, verify_workload_manifest
from ._snp import measurement, report_data, reported_tcb, verify_report_signature
from ._verify import VerifiedTuple, _load_chain, _pick_leaf, _verify_chain

_HCL_HEADER_SIZE = 32
_HCL_SNP_SIZE = 1184
_HCL_VAR_HEADER_SIZE = 12
_HCL_INNER_TLV_HEADER_SIZE = 8
_TPM_GENERATED = 0xFF544347
_TPM_ST_ATTEST_QUOTE = 0x8018
_TPM_ALG_SHA256 = 0x000B


def verify_az_vtpm(
    envelope: EnvelopeAzVTPM,
    bundle_jws: str,
    release_root_pubkey: Ed25519PublicKey,
    live_tls_spki: bytes,
    *,
    now: datetime | None = None,
    skip_chain_verify: bool = False,
) -> VerifiedTuple:
    """Run the eight Azure-vTPM verification steps (spec §6).

    Steps mirror the Go reference (``VerifyAzVTPM``):

      1. Decode HCL → (snp_report, runtime_data).
      2. Verify VCEK chain + SNP report signature.
      3. Extract AK from runtime_data.
      4. SNP REPORT_DATA[0:32] == SHA-256(runtime_data).
      5. TPMS_ATTEST.qualifyingData == SHA-256(spki || tag).
      6. TPMS_ATTEST.pcrDigest == SHA-256(concat(envelope PCRs)).
      7. RSA-SSA SHA-256 over TPMS_ATTEST verifies under AK.
      8. Allowlists / TCB / manifest / live SPKI.
    """
    if envelope.schema != ENVELOPE_SCHEMA_V1_AZ_VTPM:
        raise SchemaMismatchError(
            f"envelope schema {envelope.schema!r} != {ENVELOPE_SCHEMA_V1_AZ_VTPM!r}"
        )

    reference = now if now is not None else datetime.now(timezone.utc)
    bundle = verify_bundle(bundle_jws, release_root_pubkey, now=reference)

    # 1. Decode HCL report.
    try:
        hcl_report = base64.b64decode(envelope.hcl_report_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise HCLReportMalformedError(f"hcl_report_b64: {exc}") from exc
    snp_report, runtime_data = split_hcl_report(hcl_report)

    measurement_hex = measurement(snp_report)
    rd = report_data(snp_report)
    tcb = reported_tcb(snp_report)

    # 2. VCEK chain + SNP signature.
    if not skip_chain_verify:
        if not bundle.amd_root_ca_pem.strip():
            raise AMDRootMissingError("trust bundle has empty amd_root_ca_pem")
        chain: list[Certificate] = _load_chain(envelope.vcek_chain_pem, "vcek_chain_pem")
        if not chain:
            raise VCEKChainInvalidError("envelope vcek_chain_pem contains no certificates")
        roots: list[Certificate] = _load_chain(bundle.amd_root_ca_pem, "amd_root_ca_pem")
        if not roots:
            raise AMDRootMissingError("amd_root_ca_pem contains no certificates")
        leaf = _pick_leaf(chain)
        _verify_chain(leaf, chain, roots)
        verify_report_signature(snp_report, leaf)

    # 3. Extract AK from runtime_data JWK.
    ak_pub = extract_ak_from_runtime_data(runtime_data)

    # 4. AK ↔ SNP binding.
    rd_hash = hashlib.sha256(runtime_data).digest()
    if rd[:32] != rd_hash:
        raise AKBindingMismatchError(
            f"SNP REPORT_DATA[0:32]={rd[:32].hex()} != sha256(runtime_data)={rd_hash.hex()}"
        )

    # 5. Decode TPMS_ATTEST and check qualifyingData binding.
    try:
        quote_msg = base64.b64decode(envelope.tpm_quote.message_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise TPMQuoteMalformedError(f"message_b64: {exc}") from exc
    quote = parse_tpms_attest(quote_msg)

    try:
        spki_bytes = bytes.fromhex(envelope.tls_spki_sha256)
        tag_bytes = bytes.fromhex(envelope.workload_identity_tag)
    except ValueError as exc:
        raise EnvelopeMalformedError(
            f"tls_spki_sha256 / workload_identity_tag hex: {exc}"
        ) from exc
    expected_qd = hashlib.sha256(spki_bytes + tag_bytes).digest()
    if quote.extra_data != expected_qd:
        raise TPMQuoteQualifyingDataMismatchError(
            f"quote.extraData={quote.extra_data.hex()} expected={expected_qd.hex()}"
        )

    # 6. PCR digest binding.
    pcr_concat = b""
    for i, p in enumerate(envelope.tpm_quote.pcrs_sha256_hex):
        try:
            pcr_concat += bytes.fromhex(p)
        except ValueError as exc:
            raise TPMQuotePCRDigestMismatchError(f"pcr[{i}] hex: {exc}") from exc
    if hashlib.sha256(pcr_concat).digest() != quote.pcr_digest:
        raise TPMQuotePCRDigestMismatchError(
            f"tpm={quote.pcr_digest.hex()} sha256(pcrs)={hashlib.sha256(pcr_concat).hexdigest()}"
        )

    # 7. RSA-SSA SHA-256 over TPMS_ATTEST under AK.
    try:
        quote_sig = base64.b64decode(envelope.tpm_quote.signature_b64, validate=True)
    except (ValueError, TypeError) as exc:
        raise TPMQuoteMalformedError(f"signature_b64: {exc}") from exc
    try:
        ak_pub.verify(
            quote_sig,
            quote_msg,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except InvalidSignature as exc:
        raise TPMQuoteSignatureInvalidError(str(exc)) from exc

    # 8. Allowlists / TCB / manifest / live SPKI binding.
    if measurement_hex not in bundle.allowed_hw_measurements:
        raise MeasurementNotAllowedError(
            f"SNP MEASUREMENT {measurement_hex} not in trust bundle allowlist "
            f"({len(bundle.allowed_hw_measurements)} entries)"
        )
    if envelope.workload_identity_tag not in bundle.allowed_workload_identity_tags:
        raise IdentityTagNotAllowedError(
            f"workload_identity_tag {envelope.workload_identity_tag} not in trust bundle "
            f"allowlist ({len(bundle.allowed_workload_identity_tags)} entries)"
        )
    if (
        tcb.boot_loader < bundle.min_tcb.boot_loader
        or tcb.snp < bundle.min_tcb.snp
        or tcb.microcode < bundle.min_tcb.microcode
    ):
        raise TCBBelowFloorError(
            f"REPORTED_TCB(boot_loader={tcb.boot_loader}, snp={tcb.snp}, "
            f"microcode={tcb.microcode}) below min_tcb"
        )
    # The quote proves which PCR values the vTPM holds, not that they are
    # acceptable: that is the bundle's decision, so it must approve them.
    quoted_pcrs = dict(zip(quote.pcr_indices, envelope.tpm_quote.pcrs_sha256_hex, strict=False))
    policy = bundle.allowed_vtpm_pcrs
    if not policy:
        raise TPMQuotePCRPolicyMismatchError(
            "trust bundle carries no allowed_vtpm_pcrs to approve the quoted PCRs"
        )
    if (
        len(quote.pcr_indices) != len(envelope.tpm_quote.pcrs_sha256_hex)
        or set(policy) != set(quoted_pcrs)
        or any(quoted_pcrs[i].lower() not in allowed for i, allowed in policy.items())
    ):
        raise TPMQuotePCRPolicyMismatchError(
            "signed PCR selection/values are not approved by allowed_vtpm_pcrs"
        )
    manifest_key = resolve_manifest_pubkey(bundle, release_root_pubkey)
    workload_manifest = verify_workload_manifest(
        envelope.workload_identity_manifest_jws,
        envelope.workload_identity_tag,
        envelope.workload,
        manifest_key,
    )
    # NOTE: we cross-check that `rd` (the SNP REPORT_DATA) is also bound to
    # the workload through `runtime_data`; the spec does *not* require
    # SNP REPORT_DATA to also equal SHA-256(spki || tag) (that role is
    # delegated to the TPM quote on this profile). So we skip the v1 step
    # ReportDataMismatchError check here — the AK-binding check above is
    # what authenticates the TPM quote chain.
    _ = ReportDataMismatchError  # silence linters; intentionally unused on this profile

    if live_tls_spki != spki_bytes:
        raise SPKIMismatchError(
            "live TLS SubjectPublicKeyInfo SHA-256 does not match envelope.tls_spki_sha256"
        )

    return VerifiedTuple(
        tls_spki_sha256=envelope.tls_spki_sha256,
        measurement=measurement_hex,
        workload_identity_tag=envelope.workload_identity_tag,
        bundle_version=bundle.version,
        bundle_valid_until=bundle.valid_until,
        workload_manifest=workload_manifest,
    )


def split_hcl_report(hcl: bytes) -> tuple[bytes, bytes]:
    """Return ``(snp_report, runtime_data_bytes)`` from an Azure HCL report.

    Real on-wire layout (Azure HCL/TVM driver):

        [0:4]    magic  ``HCLA``
        [4:8]    version (=1)
        [8:12]   report_size
        [12:16]  report_type (=2 SNP)
        [16:32]  reserved
        [32:1216]   SNP attestation report (1184 bytes)
        [1216:1228] OuterVarHeader (data_size: u32, version: u32, type: u32)
        [1228:1228+data_size]  variable-data payload, a sequence of TLV
                               entries: { entry_type: u32, entry_size: u32,
                               entry_bytes: entry_size }.

    The first TLV entry whose body starts with ``{`` is taken as
    ``runtime_data`` (Azure currently always emits it first).
    """
    min_size = _HCL_HEADER_SIZE + _HCL_SNP_SIZE + _HCL_VAR_HEADER_SIZE + _HCL_INNER_TLV_HEADER_SIZE
    if len(hcl) < min_size:
        raise HCLReportMalformedError(f"too short ({len(hcl)} bytes)")
    if hcl[:4] != b"HCLA":
        raise HCLReportMalformedError(f"magic={hcl[:4]!r} want b'HCLA'")
    report_type = struct.unpack_from("<I", hcl, 12)[0]
    if report_type != 2:
        raise HCLReportMalformedError(f"report_type={report_type} want 2 (SNP)")
    snp_report = hcl[_HCL_HEADER_SIZE : _HCL_HEADER_SIZE + _HCL_SNP_SIZE]
    var_off = _HCL_HEADER_SIZE + _HCL_SNP_SIZE
    outer_size = struct.unpack_from("<I", hcl, var_off)[0]
    max_outer = len(hcl) - var_off - _HCL_VAR_HEADER_SIZE
    if outer_size < _HCL_INNER_TLV_HEADER_SIZE or outer_size > max_outer:
        raise HCLReportMalformedError(f"bad outer var-data size {outer_size}")
    payload_start = var_off + _HCL_VAR_HEADER_SIZE
    payload = hcl[payload_start : payload_start + outer_size]
    off = 0
    while off + _HCL_INNER_TLV_HEADER_SIZE <= len(payload):
        entry_size = struct.unpack_from("<I", payload, off + 4)[0]
        body_start = off + _HCL_INNER_TLV_HEADER_SIZE
        body_end = body_start + entry_size
        if entry_size == 0 or body_end > len(payload):
            raise HCLReportMalformedError(
                f"bad TLV entry_size={entry_size} at off={off} (payload={len(payload)})"
            )
        body = payload[body_start:body_end]
        if body[:1] == b"{":
            return snp_report, body
        off = body_end
    raise HCLReportMalformedError("no JSON runtime_data TLV entry found")


def extract_ak_from_runtime_data(runtime_data: bytes) -> rsa.RSAPublicKey:
    """Return the Azure HCL Attestation Key (AK) as an RSA public key.

    ``runtime_data`` shape (Azure HCL):

        {"keys":[{"kty":"RSA","kid":"HCLAkPub","e":"AQAB","n":"...base64url..."},
                 ...]}
    """
    try:
        doc = json.loads(runtime_data)
    except (ValueError, TypeError, UnicodeDecodeError) as exc:
        raise RuntimeDataMalformedError(f"json: {exc}") from exc
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list):
        raise RuntimeDataMalformedError("missing 'keys' array")
    for k in keys:
        if not isinstance(k, dict):
            continue
        if k.get("kid") != "HCLAkPub" or k.get("kty") != "RSA":
            continue
        n_str = k.get("n")
        e_str = k.get("e")
        if not isinstance(n_str, str) or not isinstance(e_str, str):
            raise RuntimeDataMalformedError("AK n/e missing or non-string")
        try:
            n_bytes = _b64url_decode(n_str)
            e_bytes = _b64url_decode(e_str)
        except ValueError as exc:
            raise RuntimeDataMalformedError(f"AK base64: {exc}") from exc
        if not n_bytes or not e_bytes:
            raise RuntimeDataMalformedError("empty AK n/e")
        n_int = int.from_bytes(n_bytes, "big")
        e_int = int.from_bytes(e_bytes, "big")
        if e_int <= 0:
            raise RuntimeDataMalformedError(f"bad AK exponent {e_int}")
        return rsa.RSAPublicNumbers(e=e_int, n=n_int).public_key()
    raise RuntimeDataMalformedError("no AK with kid=HCLAkPub")


@dataclass(frozen=True, slots=True)
class _TPMSAttest:
    extra_data: bytes
    pcr_digest: bytes
    pcr_indices: tuple[int, ...]


def parse_tpms_attest(buf: bytes) -> _TPMSAttest:
    """Decode the TCG ``TPMS_ATTEST`` wire structure (no ``TPM2B`` size prefix).

    Layout (TCG TPM 2.0 Library, Part 2):

        magic           uint32   0xff544347  ("\\xffTCG")
        type            uint16   0x8018      (TPM_ST_ATTEST_QUOTE)
        qualifiedSigner TPM2B_NAME  (uint16 size + bytes)
        extraData       TPM2B_DATA  (uint16 size + bytes)
        clockInfo       17 bytes
        firmwareVersion uint64
        attested        TPMU_ATTEST  (TPMS_QUOTE_INFO):
            pcrSelect   TPML_PCR_SELECTION (uint32 count + N selections)
            pcrDigest   TPM2B_DIGEST  (uint16 size + bytes)
    """
    r = _BERead(buf)
    try:
        magic = r.u32()
        if magic != _TPM_GENERATED:
            raise TPMQuoteMalformedError(f"bad magic 0x{magic:08x} (want 0x{_TPM_GENERATED:08x})")
        typ = r.u16()
        if typ != _TPM_ST_ATTEST_QUOTE:
            raise TPMQuoteMalformedError(
                f"type 0x{typ:04x} (want 0x{_TPM_ST_ATTEST_QUOTE:04x} TPM_ST_ATTEST_QUOTE)"
            )
        r.tpm2b()  # qualifiedSigner (discard)
        extra_data = r.tpm2b()
        r.skip(17)  # clockInfo
        r.u64()     # firmwareVersion
        if r.u32() != 1 or r.u16() != _TPM_ALG_SHA256 or r.u8() != 3:
            raise TPMQuoteMalformedError(
                "expected one SHA-256 PCR bank with 24-bit selection"
            )
        r.skip(3)
        mask = r.buf[r.pos - 3 : r.pos]
        pcr_indices = tuple(i for i in range(24) if mask[i >> 3] & (1 << (i % 8)))
        pcr_digest = r.tpm2b()
    except _BEReadShort as exc:
        raise TPMQuoteMalformedError(str(exc)) from exc
    return _TPMSAttest(
        extra_data=bytes(extra_data),
        pcr_digest=bytes(pcr_digest),
        pcr_indices=pcr_indices,
    )


# ── helpers ───────────────────────────────────────────────────────────


class _BEReadShort(Exception):
    pass


class _BERead:
    """Big-endian byte reader for TPM wire structures."""

    __slots__ = ("buf", "pos")

    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0

    def _need(self, n: int, what: str) -> None:
        if self.pos + n > len(self.buf):
            raise _BEReadShort(f"short read {what} (need {n}, have {len(self.buf) - self.pos})")

    def u8(self) -> int:
        self._need(1, "u8")
        v = self.buf[self.pos]
        self.pos += 1
        return v

    def u16(self) -> int:
        self._need(2, "u16")
        v = int(struct.unpack_from(">H", self.buf, self.pos)[0])
        self.pos += 2
        return v

    def u32(self) -> int:
        self._need(4, "u32")
        v = int(struct.unpack_from(">I", self.buf, self.pos)[0])
        self.pos += 4
        return v

    def u64(self) -> int:
        self._need(8, "u64")
        v = int(struct.unpack_from(">Q", self.buf, self.pos)[0])
        self.pos += 8
        return v

    def skip(self, n: int) -> None:
        self._need(n, "skip")
        self.pos += n

    def tpm2b(self) -> bytes:
        size = self.u16()
        self._need(size, "tpm2b")
        out = self.buf[self.pos : self.pos + size]
        self.pos += size
        return out


def _b64url_decode(s: str) -> bytes:
    # Tolerate base64url with or without padding.
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


__all__ = [
    "extract_ak_from_runtime_data",
    "parse_tpms_attest",
    "split_hcl_report",
    "verify_az_vtpm",
]
