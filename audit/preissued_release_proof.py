"""Verify a preissued release proof in a bounded, synthetic exercise.

The caller supplies pins and evaluation time independently of the payload.
This module returns an observation and has no publishing or signing entry point.
"""

from datetime import datetime, timedelta
from hashlib import sha256
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from audit.export_input_contract import ExportInputError, MAX_JSON_BYTES, strict_json
from audit.release_issuer_intake import MAX_ENVELOPE_BYTES, signature_message

PROOF_SCHEMA = "usbay.synthetic_preissued_release_proof.v1"
STATUS_SCHEMA = "usbay.synthetic_release_issuer_status.v1"
PURPOSE = "tenant_audit_export"
IDENTIFIER = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
SHA256 = r"[0-9a-f]{64}"
SCOPE = {
    "issuer_id": IDENTIFIER,
    "tenant_id": IDENTIFIER,
    "repository": rf"{IDENTIFIER}/{IDENTIFIER}",
    "git_commit": r"[0-9a-f]{40}",
    "policy_bundle_hash": SHA256,
    "release_id": IDENTIFIER,
    "previous_release_hash": SHA256,
    "manifest_sha256": SHA256,
    "lineage_checkpoint_sha256": SHA256,
}
PIN_FIELDS = {**SCOPE, "issuer_public_key": SHA256, "issuer_status_sha256": SHA256}
MANIFEST_FIELDS = ("tenant_id", "git_commit", "policy_bundle_hash", "release_id", "previous_release_hash")
STATUS_SCOPE_FIELDS = ("issuer_id", "tenant_id", "repository", "git_commit")
MAX_PROOF_WINDOW = timedelta(hours=24)
MAX_STATUS_WINDOW = timedelta(minutes=5)
MAX_PREDECESSORS = 32
MAX_PREDECESSOR_BYTES = 64 * 1024


def _record(raw: bytes, limit: int, reason: str) -> dict:
    if type(raw) is not bytes or len(raw) > limit:
        raise ExportInputError(reason)
    parsed = strict_json(raw)
    if type(parsed) is not dict:
        raise ExportInputError(reason)
    return parsed


def _window(record: dict, start: str, now: datetime, maximum: timedelta, reason: str) -> None:
    try:
        values = (record[start], record["expires_at"])
        pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
        if not all(type(v) is str and re.fullmatch(pattern, v) for v in values):
            raise ValueError
        issued, expires = (datetime.fromisoformat(v[:-1] + "+00:00") for v in values)
        if not issued <= now < expires or expires - issued > maximum:
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise ExportInputError(reason) from None


def _verify_lineage(predecessors: tuple[bytes, ...], pins: dict) -> int:
    """Follow exact manifest bytes newest first, ending at the trusted checkpoint."""
    if type(predecessors) is not tuple or not 1 <= len(predecessors) <= MAX_PREDECESSORS:
        raise ExportInputError("PREISSUED_RELEASE_LINEAGE_INVALID")
    expected = pins["previous_release_hash"]
    checkpoint = pins["lineage_checkpoint_sha256"]
    seen_releases = {pins["release_id"]}
    seen_digests = {pins["manifest_sha256"]}
    for index, raw in enumerate(predecessors):
        manifest = _record(raw, MAX_PREDECESSOR_BYTES, "PREISSUED_RELEASE_LINEAGE_INVALID")
        if sha256(raw).hexdigest() != expected or expected in seen_digests:
            raise ExportInputError("PREISSUED_RELEASE_LINEAGE_DIGEST_MISMATCH")
        if any(manifest.get(name) != pins[name] for name in ("tenant_id", "repository")):
            raise ExportInputError("PREISSUED_RELEASE_LINEAGE_SCOPE_MISMATCH")
        release_id = manifest.get("release_id")
        if type(release_id) is not str or re.fullmatch(IDENTIFIER, release_id) is None or release_id in seen_releases:
            raise ExportInputError("PREISSUED_RELEASE_LINEAGE_INVALID")
        seen_releases.add(release_id)
        seen_digests.add(expected)
        if expected == checkpoint:
            if index != len(predecessors) - 1:
                raise ExportInputError("PREISSUED_RELEASE_LINEAGE_TRAILING_INPUT")
            return index + 1
        expected = manifest.get("previous_release_hash")
        if type(expected) is not str or re.fullmatch(SHA256, expected) is None:
            raise ExportInputError("PREISSUED_RELEASE_LINEAGE_INVALID")
    raise ExportInputError("PREISSUED_RELEASE_LINEAGE_CHECKPOINT_MISSING")


def inspect_preissued_release_proof(
    manifest_bytes: bytes, proof_bytes: bytes, issuer_status_bytes: bytes, *,
    predecessor_manifests: tuple[bytes, ...], pins: dict, now: datetime,
) -> dict:
    """Observe signature, exact manifest, issuer status and the pinned hash chain."""
    if type(pins) is not dict:
        raise ExportInputError("PREISSUED_RELEASE_PIN_INVALID")
    pins = dict(pins)
    if set(pins) != set(PIN_FIELDS) or any(
        type(pins[name]) is not str or re.fullmatch(pattern, pins[name]) is None
        for name, pattern in PIN_FIELDS.items()
    ):
        raise ExportInputError("PREISSUED_RELEASE_PIN_INVALID")
    if type(now) is not datetime or now.utcoffset() is None:
        raise ExportInputError("PREISSUED_RELEASE_TIME_INVALID")

    envelope = _record(proof_bytes, MAX_ENVELOPE_BYTES, "PREISSUED_RELEASE_PROOF_INVALID")
    if set(envelope) != {"claims", "signature"}:
        raise ExportInputError("PREISSUED_RELEASE_PROOF_INVALID")
    claims, signature = envelope["claims"], envelope["signature"]
    if (type(claims) is not dict
            or set(claims) != {*SCOPE, "schema", "purpose", "issuer_key_sha256", "issued_at", "expires_at"}
            or claims["schema"] != PROOF_SCHEMA or claims["purpose"] != PURPOSE
            or type(signature) is not str or re.fullmatch(r"[0-9a-f]{128}", signature) is None):
        raise ExportInputError("PREISSUED_RELEASE_PROOF_INVALID")
    public_key = bytes.fromhex(pins["issuer_public_key"])
    fingerprint = sha256(public_key).hexdigest()
    if claims["issuer_key_sha256"] != fingerprint or any(claims[name] != pins[name] for name in SCOPE):
        raise ExportInputError("PREISSUED_RELEASE_SCOPE_MISMATCH")
    _window(claims, "issued_at", now, MAX_PROOF_WINDOW, "PREISSUED_RELEASE_PROOF_TIME_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(signature), signature_message(claims))
    except InvalidSignature:
        raise ExportInputError("PREISSUED_RELEASE_SIGNATURE_INVALID") from None

    status = _record(issuer_status_bytes, MAX_ENVELOPE_BYTES, "PREISSUED_RELEASE_STATUS_INVALID")
    if sha256(issuer_status_bytes).hexdigest() != pins["issuer_status_sha256"]:
        raise ExportInputError("PREISSUED_RELEASE_STATUS_DIGEST_MISMATCH")
    if (set(status) != {*STATUS_SCOPE_FIELDS, "schema", "issuer_key_sha256", "status", "observed_at", "expires_at"}
            or status["schema"] != STATUS_SCHEMA or status["issuer_key_sha256"] != fingerprint
            or any(status[name] != pins[name] for name in STATUS_SCOPE_FIELDS)):
        raise ExportInputError("PREISSUED_RELEASE_STATUS_SCOPE_MISMATCH")
    _window(status, "observed_at", now, MAX_STATUS_WINDOW, "PREISSUED_RELEASE_STATUS_STALE")
    if status["status"] != "ACTIVE":
        raise ExportInputError("PREISSUED_RELEASE_ISSUER_NOT_ACTIVE")

    manifest = _record(manifest_bytes, MAX_JSON_BYTES, "PREISSUED_RELEASE_MANIFEST_INVALID")
    if sha256(manifest_bytes).hexdigest() != pins["manifest_sha256"]:
        raise ExportInputError("PREISSUED_RELEASE_MANIFEST_DIGEST_MISMATCH")
    if any(manifest.get(name) != pins[name] for name in MANIFEST_FIELDS):
        raise ExportInputError("PREISSUED_RELEASE_MANIFEST_SCOPE_MISMATCH")
    lineage_count = _verify_lineage(predecessor_manifests, pins)
    return {
        "status": "SYNTHETIC_PREISSUED_RELEASE_VERIFIED",
        "manifest_sha256": pins["manifest_sha256"],
        "issuer_status_sha256": pins["issuer_status_sha256"],
        "lineage_checkpoint_sha256": pins["lineage_checkpoint_sha256"],
        "verified_predecessor_count": lineage_count,
        "operational_export_authorized": False,
    }
