"""Combine complete export verification with a separate native test timestamp."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import tempfile

from audit.export_input_contract import (
    MAX_JSON_BYTES,
    PACKAGE_FILES,
    _identity,
    read_regular,
    strict_json,
)
from audit.export_intake_v2 import inspect_preissued_export_v2
from audit.export_timestamp_v2 import CORE_FILES, canonical, digest
from audit.exporter import verify_tenant_package
from security.deployment_attestation import (
    assert_runtime_provenance_authority,
    environment_mode,
    resolve_runtime_provenance_authority,
)
from security.runtime_artifact_authority import artifact_runtime_required


class ExportTimestampReviewError(RuntimeError):
    """Fixed denial reason for the synthetic review boundary."""


@dataclass(frozen=True)
class ExportTimestampReview:
    export_sha256: str
    native_manifest_sha256: str
    timestamp_response_sha256: str
    timestamp_request_sha256: str
    crls_sha256: str
    source_manifest_sha256: str
    verifier_inputs_sha256: str
    release_sha256: str
    policy_bundle_sha256: str
    evaluated_at: str
    scope: str = field(default="SYNTHETIC_REVIEW_ONLY", init=False)


def export_resource_reference(files: dict[str, bytes]) -> str:
    """Commit to the exact V1 inventory in the signed native V2 resource."""
    if set(files) != PACKAGE_FILES:
        raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_INVENTORY_INVALID")
    return "sha256:" + digest(canonical({
        "domain": "USBAY_SYNTHETIC_TIMESTAMP_REVIEW_EXPORT_V1",
        "file_sha256": {name: digest(raw) for name, raw in files.items()},
    }))


def _snapshot(root: Path) -> tuple[tuple, dict[str, bytes]]:
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_PATH_INVALID")
    before = _identity(root.lstat())
    with os.scandir(root) as entries:
        if {entry.name for _, entry in zip(range(len(PACKAGE_FILES) + 1), entries)} != PACKAGE_FILES:
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_INVENTORY_INVALID")
    files = {}
    total = 0
    for name in sorted(PACKAGE_FILES):
        files[name] = read_regular(root, name, 2 * 1024 * 1024)
        total += len(files[name])
        if total > 32 * 1024 * 1024:
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_TOO_LARGE")
    if _identity(root.lstat()) != before:
        raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_CHANGED")
    return before, files


def _require_synthetic_context() -> None:
    if os.getenv("USBAY_ENV") != "test" or environment_mode() != "test" or artifact_runtime_required():
        raise ExportTimestampReviewError("TIMESTAMP_REVIEW_SYNTHETIC_CONTEXT_REQUIRED")


def review_timestamped_export(
    package_path: Path, inputs: Path, *, verifier_profile: Path
) -> ExportTimestampReview:
    """Verify both packages without changing either or adopting provided trust."""
    try:
        _require_synthetic_context()
        root = Path(package_path).absolute()
        intake = Path(inputs).absolute()
        profile_path = Path(verifier_profile).absolute()
        if (profile_path.is_relative_to(root) or profile_path.is_relative_to(intake)
                or root.is_relative_to(intake) or intake.is_relative_to(root)):
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_INDEPENDENT_INPUTS_REQUIRED")
        profile_raw = read_regular(profile_path.parent, profile_path.name, MAX_JSON_BYTES)
        profile = strict_json(profile_raw)
        if (type(profile) is not dict or profile.get("source_producer_scope") != "test"
                or profile.get("source_verifier_mode") != "test"):
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_SYNTHETIC_PROFILE_REQUIRED")

        # Each layer reuses its own validator. The review requires a separately
        # configured and verified release, never one selected from the package.
        bindings = profile["bindings"]
        configured_release = os.getenv("USBAY_GOVERNANCE_RELEASE_PATH", "").strip()
        if not configured_release:
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_RELEASE_REQUIRED")
        release_path = Path(configured_release)
        if (not release_path.is_absolute() or release_path.is_relative_to(root)
                or release_path.is_relative_to(intake)):
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_INDEPENDENT_INPUTS_REQUIRED")
        authority = resolve_runtime_provenance_authority(
            release_path, expected_git_commit=bindings["source_commit"],
        )
        if authority.tenant_id != bindings["tenant_id"]:
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_TENANT_MISMATCH")

        before, files = _snapshot(root)
        reference = export_resource_reference(files)
        if bindings["resource_reference"] != reference:
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_BINDING_MISMATCH")

        native = inspect_preissued_export_v2(intake, verifier_inputs=profile)
        observed = dict(native.package.observed_file_hashes)
        if any(observed[name] != digest(files[name]) for name in CORE_FILES):
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_CORE_BINDING_MISMATCH")

        # The existing verifier writes a derived report. Use a private copy of
        # the exact captured bytes and discard all files when review completes.
        with tempfile.TemporaryDirectory(prefix="usbay-export-review-") as directory:
            copy = Path(directory)
            for name, raw in files.items():
                with (copy / name).open("xb") as stream:
                    stream.write(raw)
            result = verify_tenant_package(copy, provenance_authority=authority)
        if result.get("result") != "PASS":
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_VERIFICATION_FAILED")

        assert_runtime_provenance_authority(authority)
        if (_snapshot(root) != (before, files)
                or read_regular(profile_path.parent, profile_path.name, MAX_JSON_BYTES) != profile_raw):
            raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EXPORT_CHANGED")
        return ExportTimestampReview(
            reference.removeprefix("sha256:"),
            native.package.manifest_sha256,
            native.package.timestamp_response_sha256,
            native.package.timestamp_request_sha256,
            native.package.crls_sha256,
            native.source_manifest_sha256,
            native.verifier_inputs_sha256,
            authority.release_hash,
            authority.policy_bundle_hash,
            profile["evaluation_time"],
        )
    except ExportTimestampReviewError:
        raise
    except Exception:
        raise ExportTimestampReviewError("TIMESTAMP_REVIEW_EVIDENCE_DENIED") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True, type=Path)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--profile", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        observation = review_timestamped_export(args.package, args.inputs, verifier_profile=args.profile)
    except ExportTimestampReviewError as error:
        print(json.dumps({"status": "DENY", "reason_code": str(error)}))
        return 1
    print(json.dumps({
        "status": "OBSERVED_ONLY_NOT_OPERATIONALLY_AUTHORIZED",
        "observation": asdict(observation),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
