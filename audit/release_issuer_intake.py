"""Read-only, public-key intake for a synthetic Mac-to-CI release handoff.

Run with `--inputs` pointing to governance_release.json and its detached
release_issuer_envelope.json. Supply `--pinned-profile` from outside the bundle
using a trusted local path. It pins the issuer ID, raw Ed25519 public key (hex),
tenant, commit and policy bundle hash. A successful result is observational.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from audit.export_input_contract import ExportInputError, MAX_JSON_BYTES, read_regular, strict_json

SCHEMA = "usbay.synthetic_release_issuer_handoff.v1"
SCOPE_FIELDS = {
    "issuer_id": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",
    "tenant_id": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",
    "git_commit": r"[0-9a-f]{40}",
    "policy_bundle_hash": r"[0-9a-f]{64}",
}
CLAIM_FIELDS = {*SCOPE_FIELDS, "schema", "manifest_sha256", "issued_at", "expires_at"}
MAX_VALIDITY = timedelta(hours=24)
MAX_ENVELOPE_BYTES = 8192
OBSERVED = "SYNTHETIC_ISSUER_HANDOFF_VERIFIED"


def _matches(value, pattern: str) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _utc(value) -> datetime:
    if _matches(value, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"):
        try:
            return datetime.fromisoformat(value[:-1] + "+00:00")
        except ValueError:
            pass
    raise ExportInputError("RELEASE_HANDOFF_TIME_INVALID")


def signature_message(claims: dict) -> bytes:
    """Canonical bytes for this synthetic protocol only."""
    return json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def verify_synthetic_release_handoff(
    manifest_bytes: bytes, envelope_bytes: bytes, *, pinned_profile: dict, now: datetime,
) -> dict:
    """Verify immutable input bytes against a separately supplied public pin."""
    if (type(pinned_profile) is not dict
            or set(pinned_profile) != {*SCOPE_FIELDS, "public_key"}
            or not _matches(pinned_profile["public_key"], r"[0-9a-f]{64}")
            or any(not _matches(pinned_profile[name], pattern) for name, pattern in SCOPE_FIELDS.items())):
        raise ExportInputError("RELEASE_HANDOFF_PROFILE_INVALID")
    if type(envelope_bytes) is not bytes or len(envelope_bytes) > MAX_ENVELOPE_BYTES:
        raise ExportInputError("RELEASE_HANDOFF_ENVELOPE_INVALID")
    envelope = strict_json(envelope_bytes)
    if type(envelope) is not dict or set(envelope) != {"claims", "signature"}:
        raise ExportInputError("RELEASE_HANDOFF_ENVELOPE_INVALID")
    claims = envelope["claims"]
    if (type(claims) is not dict or set(claims) != CLAIM_FIELDS or claims["schema"] != SCHEMA
            or not _matches(claims["manifest_sha256"], r"[0-9a-f]{64}")
            or not _matches(envelope["signature"], r"[0-9a-f]{128}")):
        raise ExportInputError("RELEASE_HANDOFF_ENVELOPE_INVALID")
    if any(claims[name] != pinned_profile[name] for name in SCOPE_FIELDS):
        raise ExportInputError("RELEASE_HANDOFF_SCOPE_MISMATCH")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_profile["public_key"]))
        key.verify(bytes.fromhex(envelope["signature"]), signature_message(claims))
    except InvalidSignature:
        raise ExportInputError("RELEASE_HANDOFF_SIGNATURE_INVALID") from None
    issued, expires = _utc(claims["issued_at"]), _utc(claims["expires_at"])
    if (not isinstance(now, datetime) or now.utcoffset() is None
            or not issued <= now < expires or expires - issued > MAX_VALIDITY):
        raise ExportInputError("RELEASE_HANDOFF_TIME_INVALID")
    if type(manifest_bytes) is not bytes or len(manifest_bytes) > MAX_JSON_BYTES:
        raise ExportInputError("RELEASE_HANDOFF_MANIFEST_INVALID")
    if sha256(manifest_bytes).hexdigest() != claims["manifest_sha256"]:
        raise ExportInputError("RELEASE_HANDOFF_MANIFEST_HASH_MISMATCH")
    manifest = strict_json(manifest_bytes)
    if (type(manifest) is not dict
            or any(manifest.get(name) != claims[name] for name in ("tenant_id", "git_commit", "policy_bundle_hash"))):
        raise ExportInputError("RELEASE_HANDOFF_MANIFEST_SCOPE_MISMATCH")
    return {"status": OBSERVED, "operational_export_authorized": False}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--pinned-profile", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        profile = args.pinned_profile.absolute()
        if profile.is_relative_to(args.inputs.absolute()):
            raise ExportInputError("RELEASE_HANDOFF_PROFILE_LOCATION_INVALID")
        result = verify_synthetic_release_handoff(
            read_regular(args.inputs, "governance_release.json", MAX_JSON_BYTES),
            read_regular(args.inputs, "release_issuer_envelope.json", MAX_ENVELOPE_BYTES),
            pinned_profile=strict_json(read_regular(profile.parent, profile.name, MAX_ENVELOPE_BYTES)),
            now=datetime.now(timezone.utc),
        )
    except ExportInputError as exc:
        result = {"status": "DENY", "reason_code": str(exc)}
    except (OSError, RuntimeError, ValueError):
        result = {"status": "DENY", "reason_code": "RELEASE_HANDOFF_INPUT_UNAVAILABLE"}
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == OBSERVED else 1


if __name__ == "__main__":
    raise SystemExit(main())
