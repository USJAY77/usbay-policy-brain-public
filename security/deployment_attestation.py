from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import math
import os
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from security.node_identity import (
    DEFAULT_NODE_ATTESTATION_POLICY_PATH,
    load_node_attestation_policy,
)
from security.tenant_context import DEFAULT_TENANT_POLICY_PATH, validate_tenant_id
from security.runtime_artifact_authority import (
    RuntimeArtifactAuthority, artifact_runtime_required, get_runtime_artifact_authority, _read_manifest,
)
from security.runtime_artifact_provenance import RuntimeArtifactError


class DeploymentAttestationError(RuntimeError):
    pass


DEFAULT_GOVERNANCE_RELEASE_PATH = Path("governance_release.json")
GENERATED_GOVERNANCE_RELEASE_DIR = Path(tempfile.gettempdir()) / "usbay-governance-release"
DEFAULT_POLICY_REGISTRY_PATH = Path("governance/policy_registry.json")
DEFAULT_POLICY_SIGNATURE_PATH = Path("governance/policy_registry.sig")
DEFAULT_POLICY_RELEASE_MANIFEST_PATH = Path("governance/policy_release_manifest.json")
POLICY_BUNDLE_FILES = (
    DEFAULT_POLICY_REGISTRY_PATH,
    DEFAULT_POLICY_SIGNATURE_PATH,
    DEFAULT_POLICY_RELEASE_MANIFEST_PATH,
    DEFAULT_NODE_ATTESTATION_POLICY_PATH,
    DEFAULT_TENANT_POLICY_PATH,
)
SIGNATURE_PREFIX = "hmac-sha256:"


@dataclass(frozen=True)
class ProvenanceContext:
    expected_commit: str
    current_commit: str
    ci_mode: bool
    accepted_commit_set: tuple[str, ...]
    ancestor_continuity: bool
    release_lineage: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "expected_commit": self.expected_commit,
            "current_commit": self.current_commit,
            "ci_mode": self.ci_mode,
            "accepted_commit_set": list(self.accepted_commit_set),
            "ancestor_continuity": self.ancestor_continuity,
            "release_lineage": self.release_lineage,
        }


@dataclass(frozen=True)
class RuntimeProvenanceAuthority:
    release_path: str
    release_hash: str
    policy_bundle_hash: str
    tenant_id: str
    provenance_context: ProvenanceContext
    authority_id: str
    artifact_authority: RuntimeArtifactAuthority | None = None

    def context_dict(self) -> dict[str, Any]:
        return self.provenance_context.to_dict()

    def to_dict(self) -> dict[str, Any]:
        return {
            "authority_id": self.authority_id,
            "release_path": self.release_path,
            "release_hash": self.release_hash,
            "policy_bundle_hash": self.policy_bundle_hash,
            "tenant_id": self.tenant_id,
            "provenance_context": self.context_dict(),
        }


@dataclass(frozen=True)
class RuntimeProvenanceBootstrap:
    context: ProvenanceContext
    diagnostics: dict[str, Any]


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


def file_sha256(path: Path) -> str:
    try:
        return sha256_bytes(path.read_bytes())
    except Exception as exc:
        raise DeploymentAttestationError("policy_bundle_artifact_missing") from exc


def policy_bundle_hash(paths: tuple[Path, ...] = POLICY_BUNDLE_FILES) -> str:
    artifacts = {path.as_posix(): file_sha256(path) for path in paths}
    return sha256_text(canonical_json(artifacts))


def _is_default_release_path(path: Path | str) -> bool:
    return Path(path) == DEFAULT_GOVERNANCE_RELEASE_PATH


def _generated_release_manifest_path() -> Path:
    raw = os.getenv("USBAY_GENERATED_GOVERNANCE_RELEASE_DIR", "").strip()
    directory = Path(raw) if raw else GENERATED_GOVERNANCE_RELEASE_DIR
    return directory / "governance_release.json"


def resolve_release_manifest_path(path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH) -> Path:
    if not _is_default_release_path(path):
        return Path(path)
    configured = os.getenv("USBAY_GOVERNANCE_RELEASE_PATH", "").strip()
    if configured:
        return Path(configured)
    if environment_mode() == "production" or artifact_runtime_required():
        raise DeploymentAttestationError("release_manifest_path_required")
    # Path selection is a read boundary, including in development.
    # Missing or invalid evidence must be rejected by the reader, never regenerated here.
    # Explicit producer entrypoints remain separate from runtime resolution.
    return _generated_release_manifest_path()


def current_git_commit() -> str:
    if artifact_runtime_required():
        return _artifact_authority().verified.source_commit
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=Path(__file__).resolve().parents[1],
            text=True,
            capture_output=True,
            check=True,
        )
    except Exception as exc:
        raise DeploymentAttestationError("git_commit_unavailable") from exc
    commit = completed.stdout.strip()
    if len(commit) != 40:
        raise DeploymentAttestationError("git_commit_unavailable")
    return commit


def environment_mode() -> str:
    from security.runtime_artifact_provenance import runtime_environment_mode

    try:
        return runtime_environment_mode(default="test")
    except RuntimeArtifactError as exc:
        raise DeploymentAttestationError(str(exc)) from None


def _artifact_authority(
    authority: RuntimeArtifactAuthority | None = None,
) -> RuntimeArtifactAuthority:
    try:
        selected = (
            get_runtime_artifact_authority(authority.root)
            if isinstance(authority, RuntimeArtifactAuthority) else get_runtime_artifact_authority()
        )
        if authority is not None and authority is not selected:
            raise RuntimeArtifactError("runtime_artifact_authority_mismatch")
        if not isinstance(selected, RuntimeArtifactAuthority):
            raise RuntimeArtifactError("runtime_artifact_authority_unverified")
        return selected.assert_fresh()
    except RuntimeArtifactError as exc:
        raise DeploymentAttestationError(str(exc)) from None


def github_actions_ci() -> bool:
    return (
        os.getenv("GITHUB_ACTIONS", "").lower() == "true"
        and bool(os.getenv("GITHUB_SHA", "").strip())
        and bool(os.getenv("GITHUB_REPOSITORY", "").strip())
    )


def _valid_git_sha(value: str | None) -> str | None:
    candidate = (value or "").strip()
    if len(candidate) == 40 and all(char in "0123456789abcdefABCDEF" for char in candidate):
        return candidate.lower()
    return None


def _git_ancestor(candidate: str, descendant: str) -> bool:
    if artifact_runtime_required():
        raise DeploymentAttestationError("runtime_git_forbidden")
    if candidate == descendant:
        return True
    try:
        completed = subprocess.run(
            ["git", "merge-base", "--is-ancestor", candidate, descendant],
            cwd=Path(__file__).resolve().parents[1],
            text=True,
            capture_output=True,
            check=False,
        )
    except Exception:
        return False
    return completed.returncode == 0


def _git_parents(commit: str) -> set[str]:
    if artifact_runtime_required():
        raise DeploymentAttestationError("runtime_git_forbidden")
    try:
        completed = subprocess.run(
            ["git", "rev-list", "--parents", "-n", "1", commit],
            cwd=Path(__file__).resolve().parents[1],
            text=True,
            capture_output=True,
            check=True,
        )
    except Exception:
        return set()
    parts = completed.stdout.strip().split()
    return set(parts[1:])


def _ci_event_commit_candidates() -> set[str]:
    event_path = os.getenv("GITHUB_EVENT_PATH", "").strip()
    if not event_path:
        return set()
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except Exception:
        return set()
    candidates: set[str] = set()

    def add(value: Any) -> None:
        commit = _valid_git_sha(str(value) if value is not None else None)
        if commit:
            candidates.add(commit)

    if isinstance(event, dict):
        for key in ("after", "before", "merge_commit_sha"):
            add(event.get(key))
        pull_request = event.get("pull_request")
        if isinstance(pull_request, dict):
            add(pull_request.get("merge_commit_sha"))
            head = pull_request.get("head")
            base = pull_request.get("base")
            if isinstance(head, dict):
                add(head.get("sha"))
            if isinstance(base, dict):
                add(base.get("sha"))
        workflow_run = event.get("workflow_run")
        if isinstance(workflow_run, dict):
            add(workflow_run.get("head_sha"))
        check_suite = event.get("check_suite")
        if isinstance(check_suite, dict):
            add(check_suite.get("head_sha"))
        merge_group = event.get("merge_group")
        if isinstance(merge_group, dict):
            add(merge_group.get("head_sha"))
            add(merge_group.get("base_sha"))
    return candidates


def _ci_commit_candidates(expected_commit: str, current_commit: str) -> set[str]:
    candidates = {expected_commit}
    current = _valid_git_sha(current_commit)
    if current:
        candidates.add(current)
    for name in ("GITHUB_SHA", "GITHUB_HEAD_SHA", "GITHUB_BASE_SHA"):
        value = _valid_git_sha(os.getenv(name))
        if value:
            candidates.add(value)
    candidates.update(_ci_event_commit_candidates())
    candidates.update(_git_parents(expected_commit))
    return candidates


def _canonical_ci_expected_commit(current_commit: str) -> str:
    github_sha = _valid_git_sha(os.getenv("GITHUB_SHA"))
    return github_sha or current_commit


def _bootstrap_commit_candidates(current_commit: str, expected_commit: str) -> set[str]:
    candidates = {expected_commit, current_commit}
    for name in ("GITHUB_SHA", "GITHUB_HEAD_SHA", "GITHUB_BASE_SHA"):
        value = _valid_git_sha(os.getenv(name))
        if value:
            candidates.add(value)
    candidates.update(_ci_event_commit_candidates())
    for commit in tuple(candidates):
        candidates.update(_git_parents(commit))
    return {commit for commit in candidates if _valid_git_sha(commit)}


def bootstrap_runtime_provenance(
    release_commit: str,
    *,
    expected_git_commit: str | None = None,
    release_lineage: bool = True,
    artifact_authority: RuntimeArtifactAuthority | None = None,
) -> RuntimeProvenanceBootstrap:
    normalized_release = _valid_git_sha(release_commit)
    if not normalized_release:
        raise DeploymentAttestationError("git_commit_mismatch")
    if artifact_authority is not None or artifact_runtime_required():
        artifact = _artifact_authority(artifact_authority)
        commit = artifact.verified.source_commit
        if normalized_release != commit or (expected_git_commit is not None and expected_git_commit != commit):
            raise DeploymentAttestationError("git_commit_mismatch")
        context = ProvenanceContext(commit, commit, False, (commit,), True, release_lineage)
        return RuntimeProvenanceBootstrap(context, {
            "runtime_provenance_bootstrap": "signed-artifact-v1",
            "verification_reference": artifact.verification_reference,
            "source_tree_reference": artifact.verified.source_tree_reference,
        })
    current_commit = current_git_commit()
    ci_mode = environment_mode() != "production" and github_actions_ci()
    expected_commit = expected_git_commit or (_canonical_ci_expected_commit(current_commit) if ci_mode else current_commit)
    accepted = {expected_commit}
    rejected_paths: list[dict[str, str]] = []
    continuity = normalized_release == expected_commit
    if ci_mode:
        candidates = _bootstrap_commit_candidates(current_commit, expected_commit)
        accepted.update(candidates)
        if normalized_release in candidates:
            continuity = True
        else:
            for candidate in sorted(candidates):
                if _git_ancestor(normalized_release, candidate):
                    continuity = True
                    accepted.add(normalized_release)
                    break
                rejected_paths.append({"release_commit": normalized_release, "candidate": candidate})
    context = ProvenanceContext(
        expected_commit=expected_commit,
        current_commit=current_commit,
        ci_mode=ci_mode,
        accepted_commit_set=tuple(sorted(accepted)),
        ancestor_continuity=continuity,
        release_lineage=release_lineage,
    )
    diagnostics = {
        "runtime_provenance_bootstrap": "v1",
        "release_commit": normalized_release,
        "expected_commit": expected_commit,
        "current_commit": current_commit,
        "ci_mode": ci_mode,
        "accepted_commit_candidates": list(context.accepted_commit_set),
        "ancestor_continuity": continuity,
        "release_lineage": release_lineage,
        "github_event_name": os.getenv("GITHUB_EVENT_NAME", ""),
        "rejected_lineage_paths": rejected_paths if not continuity else [],
    }
    return RuntimeProvenanceBootstrap(context=context, diagnostics=diagnostics)


def provenance_context(
    release_commit: str,
    *,
    expected_git_commit: str | None = None,
    release_lineage: bool = True,
) -> ProvenanceContext:
    return bootstrap_runtime_provenance(
        release_commit,
        expected_git_commit=expected_git_commit,
        release_lineage=release_lineage,
    ).context


def _context_from_mapping(context: dict[str, Any]) -> ProvenanceContext:
    try:
        accepted = context["accepted_commit_set"]
        if not isinstance(accepted, list):
            raise TypeError
        return ProvenanceContext(
            expected_commit=str(context["expected_commit"]),
            current_commit=str(context["current_commit"]),
            ci_mode=bool(context["ci_mode"]),
            accepted_commit_set=tuple(str(commit) for commit in accepted),
            ancestor_continuity=bool(context["ancestor_continuity"]),
            release_lineage=bool(context["release_lineage"]),
        )
    except Exception as exc:
        raise DeploymentAttestationError("provenance_context_invalid") from exc


def validate_normalized_provenance_context(context: dict[str, Any], release_commit: str | None = None) -> ProvenanceContext:
    normalized = _context_from_mapping(context)
    if not normalized.release_lineage:
        raise DeploymentAttestationError("rollback_lineage_ambiguous")
    if not normalized.ancestor_continuity and (
        release_commit is None or release_commit not in normalized.accepted_commit_set
    ):
        raise DeploymentAttestationError("git_commit_mismatch")
    return normalized


def normalized_provenance_context(path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH) -> dict[str, Any]:
    return resolve_runtime_provenance_authority(path).context_dict()


def _authority_id(
    path: Path | str, release_digest: str, context: dict[str, Any],
    artifact: RuntimeArtifactAuthority | None = None,
) -> str:
    payload = {
        "context": context,
        "release_hash": release_digest,
    }
    if artifact is not None:
        payload["runtime_artifact"] = {
            "producer_key_id": artifact.verified.producer_key_id,
            "source_tree_reference": artifact.verified.source_tree_reference,
            "verification_reference": artifact.verification_reference,
            "managed_set_hash": artifact.verified.managed_set_hash,
        }
    return sha256_text(canonical_json(payload))


def resolve_runtime_provenance_authority(
    path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH,
    *,
    artifact_authority: RuntimeArtifactAuthority | None = None,
    expected_git_commit: str | None = None,
) -> RuntimeProvenanceAuthority:
    artifact = (
        _artifact_authority(artifact_authority)
        if artifact_authority is not None or artifact_runtime_required() else None
    )
    path = resolve_release_manifest_path(path)
    manifest = _load_manifest(path)
    if expected_git_commit is not None and (
        _valid_git_sha(expected_git_commit) != expected_git_commit
        or manifest.get("git_commit") != expected_git_commit
    ):
        raise DeploymentAttestationError("git_commit_mismatch")
    bootstrap = bootstrap_runtime_provenance(
        str(manifest.get("git_commit", "")),
        expected_git_commit=expected_git_commit,
        artifact_authority=artifact,
    )
    if expected_git_commit is not None and bootstrap.context.current_commit != expected_git_commit:
        raise DeploymentAttestationError("git_commit_mismatch")
    context = bootstrap.context.to_dict()
    summary = validate_release_manifest(
        path, expected_provenance_context=context, artifact_authority=artifact,
    )
    if summary["provenance_context"] != context:
        raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
    normalized = validate_normalized_provenance_context(context, str(manifest.get("git_commit", "")))
    release_digest = str(summary["release_hash"])
    return RuntimeProvenanceAuthority(
        release_path=str(Path(path)),
        release_hash=release_digest,
        policy_bundle_hash=str(summary["policy_bundle_hash"]),
        tenant_id=str(summary["tenant_id"]),
        provenance_context=normalized,
        authority_id=_authority_id(path, release_digest, context, artifact),
        artifact_authority=artifact,
    )


def runtime_provenance_bootstrap_diagnostics(
    path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH,
) -> dict[str, Any]:
    path = resolve_release_manifest_path(path)
    manifest = _load_manifest(path)
    return bootstrap_runtime_provenance(str(manifest.get("git_commit", ""))).diagnostics


def write_runtime_provenance_bootstrap_diagnostics(
    path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH,
    output_path: Path | str = "runtime_provenance_bootstrap.json",
) -> dict[str, Any]:
    diagnostics = runtime_provenance_bootstrap_diagnostics(path)
    target = Path(output_path)
    target.write_text(canonical_json(diagnostics) + "\n", encoding="utf-8")
    return diagnostics


def assert_runtime_provenance_authority(
    authority: RuntimeProvenanceAuthority,
    path: Path | str | None = None,
) -> RuntimeProvenanceAuthority:
    if not isinstance(authority, RuntimeProvenanceAuthority):
        raise DeploymentAttestationError("runtime_provenance_authority_required")
    if authority.artifact_authority is not None:
        _artifact_authority(authority.artifact_authority)
    release_path = path or authority.release_path
    context = authority.context_dict()
    summary = validate_release_manifest(
        release_path, expected_provenance_context=context,
        artifact_authority=authority.artifact_authority,
    )
    if summary["release_hash"] != authority.release_hash:
        raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
    if summary["policy_bundle_hash"] != authority.policy_bundle_hash:
        raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
    if summary["tenant_id"] != authority.tenant_id:
        raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
    if summary["provenance_context"] != context:
        raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
    if _authority_id(release_path, authority.release_hash, context, authority.artifact_authority) != authority.authority_id:
        raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
    return authority


def commit_continuity_valid(release_commit: str, expected_commit: str) -> bool:
    context = provenance_context(release_commit, expected_git_commit=expected_commit)
    if not context.ci_mode:
        return release_commit == expected_commit
    return context.ancestor_continuity or release_commit in context.accepted_commit_set


def _signing_material(signing_material: str | None = None) -> str:
    # A development default is never an independent production authority.
    mode = environment_mode()
    explicit_development = mode == "test" and any(
        name in os.environ for name in ("USBAY_ENV", "USBAY_ENVIRONMENT")
    )
    development_material = "usbay-local-deployment-signing-material-v1"
    material = (
        os.getenv("USBAY_DEPLOYMENT_SIGNING_MATERIAL")
        if signing_material is None else signing_material
    )
    if material is None or not material.strip():
        if explicit_development:
            return development_material
        raise DeploymentAttestationError("deployment_signing_material_required")
    if material.strip() == development_material and not explicit_development:
        raise DeploymentAttestationError("development_signing_material_denied")
    return material


def signature_payload(manifest: dict[str, Any]) -> dict[str, Any]:
    payload = dict(manifest)
    payload.pop("release_signature", None)
    return payload


def release_hash(manifest: dict[str, Any]) -> str:
    return sha256_text(canonical_json(signature_payload(manifest)))


def sign_release_manifest(manifest: dict[str, Any], signing_material: str | None = None) -> str:
    digest = hmac.new(
        _signing_material(signing_material).encode("utf-8"),
        canonical_json(signature_payload(manifest)).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{SIGNATURE_PREFIX}{digest}"


def verify_release_signature(manifest: dict[str, Any]) -> bool:
    signature = manifest.get("release_signature")
    if not isinstance(signature, str) or not signature.startswith(SIGNATURE_PREFIX):
        return False
    expected = sign_release_manifest(manifest)
    return hmac.compare_digest(signature, expected)


def _parse_utc(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except Exception as exc:
        raise DeploymentAttestationError("deployment_timestamp_invalid") from exc
    if parsed.tzinfo is None:
        raise DeploymentAttestationError("deployment_timestamp_invalid")
    return parsed.astimezone(timezone.utc)


def _enrolled_node_ids(policy_path: Path | str = DEFAULT_NODE_ATTESTATION_POLICY_PATH) -> set[str]:
    policy = load_node_attestation_policy(policy_path)
    return {
        str(entry["node_id"])
        for entry in policy["enrolled_nodes"].values()
        if isinstance(entry, dict) and entry.get("node_id")
    }


def _canonical_activating_node_id(policy_path: Path | str = DEFAULT_NODE_ATTESTATION_POLICY_PATH) -> str:
    policy = load_node_attestation_policy(policy_path)
    enrolled = policy["enrolled_nodes"]
    gateway_nodes = sorted(
        str(entry["node_id"])
        for entry in enrolled.values()
        if isinstance(entry, dict) and entry.get("role") == "gateway" and entry.get("node_id")
    )
    if gateway_nodes:
        return gateway_nodes[0]
    node_ids = sorted(
        str(entry["node_id"])
        for entry in enrolled.values()
        if isinstance(entry, dict) and entry.get("node_id")
    )
    if not node_ids:
        raise DeploymentAttestationError("activating_node_unknown")
    return node_ids[0]


def _release_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise DeploymentAttestationError("release_manifest_duplicate_field")
        result[key] = value
    return result


def _release_constant(value: str):
    raise DeploymentAttestationError("release_manifest_invalid")


def _release_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise DeploymentAttestationError("release_manifest_invalid")
    return number


def _bounded_release_read_reason(path: Path, error: BaseException) -> str:
    """Map a failed read to a content-free denial. Never a success or repair path.

    Absence stays release_manifest_missing. A present file that cannot be read
    is release_manifest_unreadable. A symlink, non-regular file, or replaced
    parent is release_manifest_substituted. Bytes over the manifest bound, or
    bytes that are not strict JSON, are release_manifest_malformed. Exception
    text, paths, and file bytes are not returned.
    """
    code = str(error) if isinstance(error, RuntimeArtifactError) else ""
    if code == "runtime_artifact_manifest_size_invalid":
        return "release_manifest_malformed"
    if code in {"runtime_artifact_manifest_file_invalid", "runtime_artifact_manifest_path_invalid"}:
        return "release_manifest_substituted"
    if code != "runtime_artifact_manifest_unavailable" and not isinstance(error, OSError):
        return "release_manifest_unreadable"
    try:
        info = Path(path).lstat()
    except FileNotFoundError:
        return "release_manifest_missing"
    except OSError:
        return "release_manifest_unreadable"
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return "release_manifest_substituted"
    return "release_manifest_unreadable"


def _load_manifest(path: Path | str) -> dict[str, Any]:
    path = resolve_release_manifest_path(path)
    try:
        resolved = Path(path).absolute()
    except OSError:
        # Normalization produced no absolute path. Deny without inspecting it.
        raise DeploymentAttestationError("release_manifest_unreadable") from None
    try:
        # Bounded regular-file/no-follow reader; no regeneration or repair.
        raw = _read_manifest(resolved)
    except (RuntimeArtifactError, OSError, ValueError, RecursionError) as error:
        raise DeploymentAttestationError(_bounded_release_read_reason(resolved, error)) from None
    try:
        manifest = json.loads(
            raw.decode("utf-8", errors="strict"), object_pairs_hook=_release_object,
            parse_constant=_release_constant, parse_float=_release_float,
        )
    except DeploymentAttestationError:
        raise
    except (ValueError, RecursionError):
        raise DeploymentAttestationError("release_manifest_malformed") from None
    if not isinstance(manifest, dict):
        raise DeploymentAttestationError("release_manifest_invalid")
    return manifest


def load_release_manifest(path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH) -> dict[str, Any]:
    return _load_manifest(path)


def _release_timestamp(value: datetime | str | None = None) -> str:
    if value is None:
        value = datetime.now(timezone.utc).replace(microsecond=0)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise DeploymentAttestationError("deployment_timestamp_invalid")
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    parsed = _parse_utc(str(value))
    return parsed.isoformat().replace("+00:00", "Z")


def _release_id(timestamp: str) -> str:
    compact = timestamp.replace("-", "").replace(":", "").replace("Z", "Z")
    return f"usbay-governance-release-{compact}"


def build_release_manifest(
    *,
    release_id: str | None = None,
    deployment_timestamp: datetime | str | None = None,
    activating_node_id: str | None = None,
    tenant_id: str = "t1",
    previous_manifest: dict[str, Any] | None = None,
    node_policy_path: Path | str = DEFAULT_NODE_ATTESTATION_POLICY_PATH,
    tenant_policy_path: Path | str = DEFAULT_TENANT_POLICY_PATH,
) -> dict[str, Any]:
    timestamp = _release_timestamp(deployment_timestamp)
    current_commit = current_git_commit()
    context = provenance_context(current_commit, expected_git_commit=current_commit)
    if not context.release_lineage or not context.ancestor_continuity:
        raise DeploymentAttestationError("git_commit_mismatch")
    validated_tenant = validate_tenant_id(tenant_id, tenant_policy_path)
    node_id = activating_node_id or _canonical_activating_node_id(node_policy_path)
    if node_id not in _enrolled_node_ids(node_policy_path):
        raise DeploymentAttestationError("activating_node_unknown")

    manifest = {
        "activating_node_id": node_id,
        "deployment_timestamp": timestamp,
        "git_commit": current_commit,
        "policy_bundle_hash": policy_bundle_hash(),
        "previous_release_hash": "GENESIS",
        "release_id": release_id or _release_id(timestamp),
        "tenant_id": validated_tenant,
    }

    if previous_manifest is not None:
        if not isinstance(previous_manifest, dict):
            raise DeploymentAttestationError("release_manifest_invalid")
        if not verify_release_signature(previous_manifest):
            raise DeploymentAttestationError("release_signature_invalid")
        previous_time = _parse_utc(str(previous_manifest.get("deployment_timestamp", "")))
        current_time = _parse_utc(timestamp)
        if previous_time > current_time:
            raise DeploymentAttestationError("deployment_timestamp_invalid")
        previous_hash = release_hash(previous_manifest)
        history = list(previous_manifest.get("release_history", []))
        history.append(previous_manifest)
        manifest["previous_release_hash"] = previous_hash
        manifest["release_history"] = history

    manifest["release_signature"] = sign_release_manifest(manifest)
    return manifest


def write_release_manifest(
    path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH,
    *,
    release_id: str | None = None,
    deployment_timestamp: datetime | str | None = None,
    activating_node_id: str | None = None,
    tenant_id: str = "t1",
    preserve_existing_lineage: bool = True,
    node_policy_path: Path | str = DEFAULT_NODE_ATTESTATION_POLICY_PATH,
    tenant_policy_path: Path | str = DEFAULT_TENANT_POLICY_PATH,
) -> dict[str, Any]:
    target = resolve_release_manifest_path(path) if _is_default_release_path(path) else Path(path)
    previous_manifest = None
    if preserve_existing_lineage and target.exists():
        previous_manifest = _load_manifest(target)
    manifest = build_release_manifest(
        release_id=release_id,
        deployment_timestamp=deployment_timestamp,
        activating_node_id=activating_node_id,
        tenant_id=tenant_id,
        previous_manifest=previous_manifest,
        node_policy_path=node_policy_path,
        tenant_policy_path=tenant_policy_path,
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = validate_release_manifest(
        target,
        expected_git_commit=manifest["git_commit"],
        expected_policy_bundle_hash=manifest["policy_bundle_hash"],
        expected_tenant_id=manifest["tenant_id"],
        node_policy_path=node_policy_path,
    )
    if summary.get("release_signature_valid") is not True:
        raise DeploymentAttestationError("release_signature_invalid")
    return manifest


def ensure_runtime_release_manifest(
    path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH,
    *,
    tenant_id: str = "t1",
    force: bool = False,
) -> Path:
    if environment_mode() == "production" or artifact_runtime_required():
        raise DeploymentAttestationError("runtime_release_generation_denied")
    if _is_default_release_path(path):
        configured = os.getenv("USBAY_GOVERNANCE_RELEASE_PATH", "").strip()
        target = Path(configured) if configured else _generated_release_manifest_path()
    else:
        target = Path(path)
    if environment_mode() == "production" and not target.exists():
        raise DeploymentAttestationError("release_manifest_missing")
    if target.exists() and not force:
        try:
            validate_release_manifest(target)
            return target
        except DeploymentAttestationError:
            if environment_mode() == "production" or not _is_default_release_path(path):
                raise
    manifest = build_release_manifest(tenant_id=tenant_id, previous_manifest=None)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = validate_release_manifest(
        target,
        expected_git_commit=manifest["git_commit"],
        expected_policy_bundle_hash=manifest["policy_bundle_hash"],
        expected_tenant_id=manifest["tenant_id"],
    )
    diagnostics = {
        "generated_manifest_path": str(target),
        "git_commit": manifest["git_commit"],
        "policy_bundle_hash": manifest["policy_bundle_hash"],
        "release_id": manifest["release_id"],
        "release_signature_valid": summary.get("release_signature_valid") is True,
        "tracked_repo_manifest_required": False,
    }
    (target.parent / "generated_manifest_path.json").write_text(
        canonical_json({"generated_manifest_path": str(target)}) + "\n",
        encoding="utf-8",
    )
    (target.parent / "manifest_generation_audit.json").write_text(
        canonical_json(diagnostics) + "\n",
        encoding="utf-8",
    )
    return target


def validate_release_manifest(
    path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH,
    *,
    expected_git_commit: str | None = None,
    expected_policy_bundle_hash: str | None = None,
    expected_tenant_id: str | None = None,
    expected_provenance_context: dict[str, Any] | None = None,
    expected_provenance_authority: RuntimeProvenanceAuthority | None = None,
    node_policy_path: Path | str = DEFAULT_NODE_ATTESTATION_POLICY_PATH,
    now: datetime | None = None,
    artifact_authority: RuntimeArtifactAuthority | None = None,
) -> dict[str, Any]:
    artifact = (
        _artifact_authority(artifact_authority)
        if artifact_authority is not None or artifact_runtime_required() else None
    )
    path = resolve_release_manifest_path(path)
    manifest = _load_manifest(path)
    if artifact is not None:
        if (
            manifest.get("git_commit") != artifact.verified.source_commit
            or (expected_git_commit is not None and expected_git_commit != artifact.verified.source_commit)
        ):
            raise DeploymentAttestationError("git_commit_mismatch")
        artifact_context = bootstrap_runtime_provenance(
            str(manifest.get("git_commit", "")), artifact_authority=artifact,
        ).context.to_dict()
        if expected_provenance_context is not None and expected_provenance_context != artifact_context:
            raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
        expected_provenance_context = artifact_context
    if expected_provenance_authority is not None:
        if artifact is not None and expected_provenance_authority.artifact_authority is not artifact:
            raise DeploymentAttestationError("runtime_provenance_authority_mismatch")
        expected_provenance_context = assert_runtime_provenance_authority(
            expected_provenance_authority,
            path,
        ).context_dict()
    required = {
        "release_id",
        "git_commit",
        "policy_bundle_hash",
        "deployment_timestamp",
        "activating_node_id",
        "tenant_id",
        "release_signature",
        "previous_release_hash",
    }
    if any(manifest.get(field) in (None, "") for field in required):
        raise DeploymentAttestationError("release_manifest_invalid")
    if not verify_release_signature(manifest):
        raise DeploymentAttestationError("release_signature_invalid")
    expected_bundle = expected_policy_bundle_hash or policy_bundle_hash()
    if manifest.get("policy_bundle_hash") != expected_bundle:
        raise DeploymentAttestationError("policy_bundle_hash_mismatch")
    if manifest.get("activating_node_id") not in _enrolled_node_ids(node_policy_path):
        raise DeploymentAttestationError("activating_node_unknown")
    tenant_id = validate_tenant_id(manifest.get("tenant_id"))
    if expected_tenant_id is not None and tenant_id != expected_tenant_id:
        raise DeploymentAttestationError("tenant_deployment_provenance_mismatch")
    deployment_time = _parse_utc(str(manifest.get("deployment_timestamp", "")))
    current_time = now or datetime.now(timezone.utc)
    if deployment_time > current_time:
        raise DeploymentAttestationError("deployment_timestamp_invalid")
    previous_hash = str(manifest.get("previous_release_hash", ""))
    release_lineage_valid = True
    if previous_hash != "GENESIS":
        history = manifest.get("release_history")
        if not isinstance(history, list) or not history:
            raise DeploymentAttestationError("rollback_lineage_ambiguous")
        previous_manifest = history[-1]
        if not isinstance(previous_manifest, dict) or release_hash(previous_manifest) != previous_hash:
            raise DeploymentAttestationError("previous_release_hash_mismatch")
        previous_time = _parse_utc(str(previous_manifest.get("deployment_timestamp", "")))
        if previous_time > deployment_time:
            raise DeploymentAttestationError("deployment_timestamp_invalid")
    if expected_provenance_context is None:
        context = provenance_context(
            str(manifest.get("git_commit", "")),
            expected_git_commit=expected_git_commit,
            release_lineage=release_lineage_valid,
        )
    else:
        context = validate_normalized_provenance_context(
            expected_provenance_context,
            str(manifest.get("git_commit", "")),
        )
    if not context.release_lineage:
        raise DeploymentAttestationError("rollback_lineage_ambiguous")
    if not context.ancestor_continuity and str(manifest.get("git_commit", "")) not in context.accepted_commit_set:
        raise DeploymentAttestationError("git_commit_mismatch")
    if artifact is not None:
        artifact.assert_fresh()
    return {
        "release_id": str(manifest["release_id"]),
        "git_commit": str(manifest["git_commit"]),
        "policy_bundle_hash": str(manifest["policy_bundle_hash"]),
        "deployment_timestamp": str(manifest["deployment_timestamp"]),
        "activating_node_id": str(manifest["activating_node_id"]),
        "tenant_id": tenant_id,
        "previous_release_hash": previous_hash,
        "release_hash": release_hash(manifest),
        "release_signature_valid": True,
        "provenance_context": context.to_dict(),
    }


def release_provenance_summary(path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH) -> dict[str, Any]:
    return validate_release_manifest(path)


def assert_startup_release_integrity(
    path: Path | str = DEFAULT_GOVERNANCE_RELEASE_PATH,
    *,
    expected_provenance_context: dict[str, Any] | None = None,
) -> None:
    validate_release_manifest(path, expected_provenance_context=expected_provenance_context)


def _main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "write-release":
        manifest = write_release_manifest()
        wrote = resolve_release_manifest_path()
        print(canonical_json({
            "git_commit": manifest["git_commit"],
            "policy_bundle_hash": manifest["policy_bundle_hash"],
            "release_id": manifest["release_id"],
            "release_signature_valid": verify_release_signature(manifest),
            "wrote": str(wrote),
        }))
        return 0
    print("usage: python3 -m security.deployment_attestation write-release", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
