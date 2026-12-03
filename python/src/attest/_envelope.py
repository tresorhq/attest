"""Typed views over the spec §7 attestation envelope and §8 trust bundle."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ._errors import BundleMalformedError, EnvelopeMalformedError, SchemaMismatchError

ENVELOPE_SCHEMA_V1 = "tresor.attestation/v1"
ENVELOPE_SCHEMA_V1_AZ_VTPM = "tresor.attestation/v1.az-snp-vtpm"
TRUST_BUNDLE_SCHEMA_V1 = "tresor.trust-bundle/v1"
WORKLOAD_MANIFEST_SCHEMA_V1 = "workload-identity/v1"


@dataclass(frozen=True, slots=True)
class Envelope:
    """The JSON returned by ``GET /attestation`` (spec §7)."""

    schema: str
    workload: str
    snp_report_b64: str
    vcek_chain_pem: str
    tls_spki_sha256: str  # lowercase hex
    workload_identity_tag: str  # lowercase hex
    workload_identity_manifest_jws: str
    trust_bundle_url: str
    issued_at: str
    max_age_seconds: int

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> Envelope:
        try:
            env = cls(
                schema=str(raw["schema"]),
                workload=str(raw["workload"]),
                snp_report_b64=str(raw["snp_report_b64"]),
                vcek_chain_pem=str(raw["vcek_chain_pem"]),
                tls_spki_sha256=str(raw["tls_spki_sha256"]).lower(),
                workload_identity_tag=str(raw["workload_identity_tag"]).lower(),
                workload_identity_manifest_jws=str(raw["workload_identity_manifest_jws"]),
                trust_bundle_url=str(raw["trust_bundle_url"]),
                issued_at=str(raw["issued_at"]),
                max_age_seconds=int(raw["max_age_seconds"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeMalformedError(f"missing/invalid field: {exc}") from exc
        if env.schema != ENVELOPE_SCHEMA_V1:
            raise SchemaMismatchError(
                f"envelope schema {env.schema!r} != {ENVELOPE_SCHEMA_V1!r}"
            )
        return env


@dataclass(frozen=True, slots=True)
class WorkloadManifest:
    """The JSON payload of the workload-identity JWS (spec §5.1)."""

    schema: str
    workload: str
    version: str
    image_digest: str
    binary_digest: str
    build_metadata: Mapping[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> WorkloadManifest:
        try:
            return cls(
                schema=str(raw["schema"]),
                workload=str(raw["workload"]),
                version=str(raw["version"]),
                image_digest=str(raw["image_digest"]),
                binary_digest=str(raw["binary_digest"]),
                build_metadata=dict(raw.get("build_metadata", {})),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeMalformedError(f"workload manifest: {exc}") from exc


@dataclass(frozen=True, slots=True)
class MinTCB:
    boot_loader: int
    snp: int
    microcode: int

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> MinTCB:
        try:
            return cls(
                boot_loader=int(raw["boot_loader"]),
                snp=int(raw["snp"]),
                microcode=int(raw["microcode"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BundleMalformedError(f"min_tcb: {exc}") from exc


@dataclass(frozen=True, slots=True)
class DelegatedKey:
    """An Ed25519 key delegated by the bundle's release-root key.

    Verifiers MUST treat the bundle JWS signature as the authorization
    for this key — the release root signs the bundle, the bundle names
    the delegate, the delegate signs the in-image manifest.
    """

    kid: str
    alg: str
    raw_pubkey_hex: str

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> DelegatedKey:
        try:
            return cls(
                kid=str(raw["kid"]),
                alg=str(raw["alg"]),
                raw_pubkey_hex=str(raw["raw_pubkey_hex"]).lower(),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BundleMalformedError(f"delegated_key: {exc}") from exc


@dataclass(frozen=True, slots=True)
class DelegatedKeys:
    """Keys the release-root authorizes via this bundle (spec §10).

    Only ``workload_manifest`` is defined today; the dataclass is open
    so the schema can grow without breaking older verifiers.
    """

    workload_manifest: DelegatedKey | None = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any] | None) -> DelegatedKeys | None:
        if raw is None:
            return None
        if not isinstance(raw, Mapping):
            raise BundleMalformedError(
                f"delegated_keys: expected object, got {type(raw).__name__}"
            )
        wm_raw = raw.get("workload_manifest")
        wm = DelegatedKey.from_dict(wm_raw) if wm_raw is not None else None
        return cls(workload_manifest=wm)


@dataclass(frozen=True, slots=True)
class TrustBundle:
    """The JSON payload of the trust-bundle JWS (spec §8)."""

    schema: str
    version: int
    workload: str
    issued_at: datetime
    valid_until: datetime
    allowed_hw_measurements: tuple[str, ...]
    allowed_workload_identity_tags: tuple[str, ...]
    min_tcb: MinTCB
    amd_root_ca_pem: str
    receipt_jwks: Mapping[str, Any] = field(default_factory=dict)
    # Two-tier delegation (spec §10, added 2026-05). When set, the SDK
    # verifies the in-image workload-identity manifest JWS under
    # ``delegated_keys.workload_manifest`` instead of under the bundle
    # signing key (release root). Older bundles omit this field; the
    # SDK then falls back to the release-root key (single-key model).
    delegated_keys: DelegatedKeys | None = None
    # Approved Azure vTPM PCR values: PCR index -> allowed SHA-256 values.
    # Required to verify a ``v1.az-snp-vtpm`` envelope; unused by ``v1``.
    allowed_vtpm_pcrs: Mapping[int, tuple[str, ...]] | None = None

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> TrustBundle:
        try:
            bundle = cls(
                schema=str(raw["schema"]),
                version=int(raw["version"]),
                workload=str(raw["workload"]),
                issued_at=_parse_rfc3339(str(raw["issued_at"])),
                valid_until=_parse_rfc3339(str(raw["valid_until"])),
                allowed_hw_measurements=tuple(
                    str(x).lower() for x in raw["allowed_hw_measurements"]
                ),
                allowed_workload_identity_tags=tuple(
                    str(x).lower() for x in raw["allowed_workload_identity_tags"]
                ),
                min_tcb=MinTCB.from_dict(raw["min_tcb"]),
                amd_root_ca_pem=str(raw.get("amd_root_ca_pem", "")),
                receipt_jwks=dict(raw.get("receipt_jwks", {})),
                delegated_keys=DelegatedKeys.from_dict(raw.get("delegated_keys")),
                allowed_vtpm_pcrs=_parse_allowed_vtpm_pcrs(raw.get("allowed_vtpm_pcrs")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BundleMalformedError(f"missing/invalid field: {exc}") from exc
        if bundle.schema != TRUST_BUNDLE_SCHEMA_V1:
            raise SchemaMismatchError(
                f"trust bundle schema {bundle.schema!r} != {TRUST_BUNDLE_SCHEMA_V1!r}"
            )
        return bundle


_PCR_VALUE_RE = re.compile(r"[0-9a-f]{64}")


def _parse_allowed_vtpm_pcrs(raw: Any) -> Mapping[int, tuple[str, ...]] | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise BundleMalformedError("allowed_vtpm_pcrs is not an object")
    policy: dict[int, tuple[str, ...]] = {}
    for index, values in raw.items():
        if (
            not isinstance(index, str)
            or not index.isascii()
            or not index.isdigit()
            or str(int(index)) != index
            or int(index) > 23
        ):
            raise BundleMalformedError(f"allowed_vtpm_pcrs: bad PCR index {index!r}")
        if (
            not isinstance(values, list)
            or not values
            or not all(isinstance(v, str) and _PCR_VALUE_RE.fullmatch(v) for v in values)
        ):
            raise BundleMalformedError(
                f"allowed_vtpm_pcrs[{index}]: expected a non-empty list of lowercase SHA-256 hex"
            )
        policy[int(index)] = tuple(values)
    return policy


def _parse_rfc3339(s: str) -> datetime:
    """Parse an RFC 3339 timestamp; tolerates a trailing ``Z``."""
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


__all__ = [
    "ENVELOPE_SCHEMA_V1",
    "ENVELOPE_SCHEMA_V1_AZ_VTPM",
    "TRUST_BUNDLE_SCHEMA_V1",
    "WORKLOAD_MANIFEST_SCHEMA_V1",
    "AzVTPMQuote",
    "DelegatedKey",
    "DelegatedKeys",
    "Envelope",
    "EnvelopeAzVTPM",
    "MinTCB",
    "TrustBundle",
    "WorkloadManifest",
]


@dataclass(frozen=True, slots=True)
class AzVTPMQuote:
    """The ``tpm_quote`` sub-document of a v1.az-snp-vtpm envelope."""

    message_b64: str
    signature_b64: str
    pcrs_sha256_hex: tuple[str, ...]

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AzVTPMQuote:
        try:
            return cls(
                message_b64=str(raw["message_b64"]),
                signature_b64=str(raw["signature_b64"]),
                pcrs_sha256_hex=tuple(str(x).lower() for x in raw["pcrs_sha256_hex"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeMalformedError(f"tpm_quote: {exc}") from exc


@dataclass(frozen=True, slots=True)
class EnvelopeAzVTPM:
    """The JSON returned by ``GET /attestation`` on Azure SEV-SNP CVMs (spec §7,
    ``v1.az-snp-vtpm`` profile)."""

    schema: str
    workload: str
    hcl_report_b64: str
    tpm_quote: AzVTPMQuote
    vcek_chain_pem: str
    tls_spki_sha256: str
    workload_identity_tag: str
    workload_identity_manifest_jws: str
    trust_bundle_url: str
    issued_at: str
    max_age_seconds: int
    ak_pub_b64: str = ""

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> EnvelopeAzVTPM:
        try:
            env = cls(
                schema=str(raw["schema"]),
                workload=str(raw["workload"]),
                hcl_report_b64=str(raw["hcl_report_b64"]),
                tpm_quote=AzVTPMQuote.from_dict(raw["tpm_quote"]),
                vcek_chain_pem=str(raw["vcek_chain_pem"]),
                tls_spki_sha256=str(raw["tls_spki_sha256"]).lower(),
                workload_identity_tag=str(raw["workload_identity_tag"]).lower(),
                workload_identity_manifest_jws=str(raw["workload_identity_manifest_jws"]),
                trust_bundle_url=str(raw["trust_bundle_url"]),
                issued_at=str(raw["issued_at"]),
                max_age_seconds=int(raw["max_age_seconds"]),
                ak_pub_b64=str(raw.get("ak_pub_b64", "")),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeMalformedError(f"missing/invalid field: {exc}") from exc
        if env.schema != ENVELOPE_SCHEMA_V1_AZ_VTPM:
            raise SchemaMismatchError(
                f"envelope schema {env.schema!r} != {ENVELOPE_SCHEMA_V1_AZ_VTPM!r}"
            )
        return env
