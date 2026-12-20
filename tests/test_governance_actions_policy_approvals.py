from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from tests.helpers.governance_policy_approvals import APPROVALS_PATH, verify_policy_approvals
from tests.helpers.governance_policy_manifest import MANIFEST_PATH


ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.governance


def _approval_decision_report(evidence: dict) -> dict[str, object]:
    report: dict[str, object] = {
        "decision": evidence.get("decision"),
        "reason": evidence.get("reason"),
    }
    if "http_status" in evidence:
        report["http_status"] = evidence["http_status"]
    if "http_diagnostic" in evidence:
        report["http_diagnostic"] = evidence["http_diagnostic"]
        # The assertion repr may be shortened by pytest. Captured stdout keeps
        # the complete bounded record in the failed test's output.
        print("USBAY_GITHUB_POLICY_HTTP_DIAGNOSTIC " + json.dumps(report, sort_keys=True))
    return report


def _synthetic_approvals() -> dict:
    # Independent temporary test fixtures, never repository adoption evidence.
    return {
        "schema": "usbay.github_actions_policy_approvals.v1",
        "fail_closed_on_missing_approval": True,
        "required_approvers": 2,
        "manifest_sha256": hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest(),
        "approvals": [
            {"approver_id": "synthetic-test-" + role, "role": role,
             "approved_at": "2026-01-01T00:00:00Z",
             "approval_reason": "Synthetic fixture only; no human authority.",
             "signature_placeholder": "SIGNATURE_PLACEHOLDER_NON_PRODUCTION_DO_NOT_TRUST"}
            for role in ("governance_owner", "security_reviewer")
        ],
    }


def _write_approval_tree(tmp_path: Path, *, approvals: dict | None = None, manifest_text: str | None = None) -> Path:
    governance = tmp_path / "governance"
    governance.mkdir(parents=True)
    manifest = manifest_text if manifest_text is not None else MANIFEST_PATH.read_text(encoding="utf-8")
    governance.joinpath("approved_github_actions_policy.manifest.json").write_text(manifest, encoding="utf-8")
    if approvals is None:
        approvals = _synthetic_approvals()
    governance.joinpath("approved_github_actions_policy.approvals.json").write_text(
        json.dumps(approvals, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return tmp_path


def test_valid_two_approval_chain_passes() -> None:
    evidence = verify_policy_approvals()

    assert evidence["decision"] == "PASS", _approval_decision_report(evidence)
    assert evidence["reason"] == "GITHUB_ACTIONS_POLICY_REVIEW_ADOPTION_VALID"
    assert evidence["required_approvers"] == 2


def test_missing_approval_file_fails_closed(tmp_path: Path) -> None:
    governance = tmp_path / "governance"
    governance.mkdir(parents=True)
    governance.joinpath("approved_github_actions_policy.manifest.json").write_text(
        MANIFEST_PATH.read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    evidence = verify_policy_approvals(root=tmp_path)

    assert evidence["decision"] == "FAIL_CLOSED"
    assert evidence["reason"] == "GITHUB_ACTIONS_POLICY_APPROVALS_MISSING"
    assert evidence["silent_pass"] is False


def test_one_approval_only_fails_closed(tmp_path: Path) -> None:
    approvals = _synthetic_approvals()
    approvals["approvals"] = approvals["approvals"][:1]
    root = _write_approval_tree(tmp_path, approvals=approvals)

    evidence = verify_policy_approvals(root=root)

    assert evidence["decision"] == "FAIL_CLOSED"
    assert evidence["reason"] == "GITHUB_ACTIONS_POLICY_APPROVALS_INSUFFICIENT"
    assert evidence["silent_pass"] is False


def test_manifest_hash_mismatch_fails_closed(tmp_path: Path) -> None:
    root = _write_approval_tree(tmp_path, manifest_text='{"changed": true}\n')

    evidence = verify_policy_approvals(root=root)

    assert evidence["decision"] == "FAIL_CLOSED"
    assert evidence["reason"] == "GITHUB_ACTIONS_POLICY_APPROVALS_MANIFEST_HASH_MISMATCH"
    assert evidence["silent_pass"] is False


def test_malformed_approval_file_fails_closed(tmp_path: Path) -> None:
    root = _write_approval_tree(tmp_path)
    root.joinpath("governance", "approved_github_actions_policy.approvals.json").write_text(
        "{not-json",
        encoding="utf-8",
    )

    evidence = verify_policy_approvals(root=root)

    assert evidence["decision"] == "FAIL_CLOSED"
    assert evidence["reason"] == "GITHUB_ACTIONS_POLICY_APPROVALS_MALFORMED"
    assert evidence["silent_pass"] is False


def test_unknown_approver_role_fails_closed(tmp_path: Path) -> None:
    approvals = _synthetic_approvals()
    approvals["approvals"][0]["role"] = "untrusted_admin"
    root = _write_approval_tree(tmp_path, approvals=approvals)

    evidence = verify_policy_approvals(root=root)

    assert evidence["decision"] == "FAIL_CLOSED"
    assert evidence["reason"] == "GITHUB_ACTIONS_POLICY_APPROVER_ROLE_UNKNOWN"
    assert evidence["silent_pass"] is False


def test_placeholder_signatures_are_non_production_scaffolding(tmp_path: Path) -> None:
    approvals = _synthetic_approvals()
    root = _write_approval_tree(tmp_path, approvals=approvals)
    evidence = verify_policy_approvals(root=root, allow_legacy_scaffolding=True)

    assert evidence["decision"] == "PASS"
    assert evidence["placeholder_signatures"] is True
    assert evidence["production_signatures"] is False
    assert evidence["recognized_placeholder_signatures"] == len(approvals["approvals"])


def test_repository_approvals_are_real_ci_policy_adoption() -> None:
    evidence = verify_policy_approvals()
    assert evidence["decision"] == "PASS", _approval_decision_report(evidence)
    assert evidence["placeholder_signatures"] is False
    assert evidence["production_signatures"] is False
    assert evidence["policy_adopted"] is True
    assert evidence["merge_authorized"] is False


def test_placeholders_cannot_authorize_adoption(tmp_path: Path) -> None:
    root = _write_approval_tree(tmp_path)
    evidence = verify_policy_approvals(root=root)
    assert evidence["decision"] == "FAIL_CLOSED"
    assert evidence["reason"] == "GITHUB_ACTIONS_POLICY_PLACEHOLDERS_NOT_ADOPTION"


def test_http_diagnostic_stdout_retains_untruncated_stage(capsys):
    record = {
        "decision": "FAIL_CLOSED",
        "reason": "GITHUB_POLICY_ADOPTION_SOURCE_HTTP_ERROR",
        "http_status": 403,
        "http_diagnostic": {
            "step": "OWNER_COMMENTS_RECHECK",
            "classification": "RATE_LIMIT_INDICATED",
            "rate_limit_remaining": 0,
            "request_id": "ABCD:EF01:CDEF:1234",
        },
        "raw": "PRIVATE_CANARY",
    }
    wanted = _approval_decision_report(record)
    line = capsys.readouterr().out.removeprefix("USBAY_GITHUB_POLICY_HTTP_DIAGNOSTIC ")
    assert json.loads(line) == wanted
    assert wanted["http_diagnostic"]["step"] == "OWNER_COMMENTS_RECHECK"
    assert "PRIVATE_CANARY" not in line
