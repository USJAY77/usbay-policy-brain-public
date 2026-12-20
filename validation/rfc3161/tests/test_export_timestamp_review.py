"""Synthetic composition using the actual export and the native test TSA."""

from datetime import datetime
import json
from pathlib import Path
import runpy
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from audit import export_intake_v2 as intake
from audit import export_timestamp_review as review
from audit import export_timestamp_v2 as v2
from audit.export_input_contract import ExportInputError, PACKAGE_FILES, require_operational_timestamp_verifier
from audit.exporter import build_tenant_package
from audit.rfc3161_crypto import TimestampCryptoError, inspect_timestamp_temporal
from security import runtime_artifact_provenance as source_contract
from security.deployment_attestation import resolve_runtime_provenance_authority, write_release_manifest
import test_export_intake_v2 as intake_vectors
import test_export_timestamp_v2 as timestamp_vectors

ROOT = Path(__file__).resolve().parents[3]


class SignedInputs:
    resign = timestamp_vectors.NativeExportV2Tests.resign
    sign_source = intake_vectors.ExportIntakeTests.sign_source
    write_reference = intake_vectors.ExportIntakeTests.write_reference

    def write_profile(self):
        self.profile["reference"]["manifest_sha256"] = self.expected_manifest
        self.write_reference()
        self.profile_path.write_bytes(v2.canonical(self.profile))


@pytest.fixture
def signed_export(tmp_path, monkeypatch, request):
    monkeypatch.setenv("USBAY_ENV", "test")
    monkeypatch.setenv("TSA_MODE", "mock")
    fixture_path = ROOT / "tests/helpers/audit_registry.py"
    install_registry = runpy.run_path(str(fixture_path))["install_isolated_audit_key_registry"]
    install_registry(monkeypatch, tmp_path)
    release = tmp_path / "synthetic-release.json"
    monkeypatch.setenv("USBAY_GOVERNANCE_RELEASE_PATH", str(release))
    write_release_manifest(release, tenant_id="t1")
    authority = resolve_runtime_provenance_authority(release)
    export = tmp_path / "export"
    build_tenant_package(tenant_id="t1", package_path=export,
                         evidence_bundle_dir=tmp_path / "bundle", provenance_authority=authority)
    if getattr(request, "param", None) == "invalid_export_signature":
        path = export / "package_signature.json"
        signature = json.loads(path.read_bytes())
        signature["signature"] = "0" * 128
        path.write_bytes(v2.canonical(signature))
    files = {path.name: path.read_bytes() for path in export.iterdir()}
    assert set(files) == PACKAGE_FILES
    commit = authority.provenance_context.current_commit
    tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip()

    fixture = SignedInputs()
    fixture.export = export
    fixture.inputs = tmp_path / "native"
    fixture.package = fixture.inputs / "package"
    fixture.package.mkdir(parents=True)
    fixture.source = fixture.inputs / "source"
    fixture.source.mkdir()
    fixture.profile_path = tmp_path / "public-profile.json"
    fixture.bindings = dict(
        tenant_id="t1", tenant_reference="sha256:" + "a" * 64, actor_reference="sha256:" + "b" * 64,
        resource_reference=review.export_resource_reference(files),
        source_commit=commit, source_tree=tree, purpose="audit_export_integrity",
        action="audit.timestamp.verify", tsa_policy_hash="sha256:" + "d" * 64,
        tsa_policy_version="synthetic-test-1", tsa_policy_oid="1.2.3.4.1",
    )
    imprint = v2.timestamp_imprint({name: v2.digest(files[name]) for name in v2.CORE_FILES}, fixture.bindings)
    fixture.vector = tmp_path / "vector"
    fixture.vector.mkdir()
    subprocess.run([str(Path(__file__).with_name("make_memory_tsa_vectors")), imprint],
                   cwd=fixture.vector, check=True, timeout=5, capture_output=True)
    files.update({
        "rfc3161_timestamp.tsr": (fixture.vector / "test-response.der").read_bytes(),
        "tsa_certificate_chain.pem": (fixture.vector / "test-tsa.pem").read_bytes(),
        "tsa_policy_oid.txt": b"1.2.3.4.1\n",
        v2.REQUEST_FILE: (fixture.vector / "test-request.der").read_bytes(),
        v2.CRL_FILE: (fixture.vector / "test-good.crl.pem").read_bytes(),
    })
    for name, raw in files.items():
        (fixture.package / name).write_bytes(raw)
    fixture.signing_key = Ed25519PrivateKey.generate()
    fixture.public_key = fixture.signing_key.public_key().public_bytes_raw()
    fixture.resign()

    fixture.source_key = Ed25519PrivateKey.generate()
    public = fixture.source_key.public_key().public_bytes_raw()
    source_bytes = b"SYNTHETIC_SOURCE_CANARY = True\n"
    (fixture.source / "source.py").write_bytes(source_bytes)
    entry = {"path": "source.py", "mode": "100644", "size": len(source_bytes), "sha256": v2.digest(source_bytes)}
    fixture.source_manifest = {
        "schema_version": source_contract.MANIFEST_SCHEMA,
        "producer_contract": source_contract.PRODUCER_CONTRACT,
        "producer_key_id": source_contract.public_key_id(public), "producer_scope": "test",
        "source_commit": commit, "source_tree_reference": tree, "managed_files": [entry],
        "managed_set_hash": v2.digest(v2.canonical([entry])), "build_reference": "github-actions:123",
        "created_at": "2026-11-06T12:00:00Z", "manifest_id": "1" * 32,
    }
    fixture.profile = {
        "schema": intake.PROFILE_SCHEMA,
        "reference": {"schema": intake.REFERENCE_SCHEMA, "repository": "fixture-owner/usbay-test",
                      "run_id": "123", "artifact_id": "456", "tenant_id": "t1",
                      "source_commit": commit, "source_tree": tree, "manifest_sha256": fixture.expected_manifest,
                      "source_manifest_sha256": ""},
        "bindings": dict(fixture.bindings), "package_signer_public_key_hex": fixture.public_key.hex(),
        "source_producer_public_key_hex": public.hex(), "source_producer_scope": "test",
        "source_verifier_mode": "test", "tsa_roots_pem": (fixture.vector / "test-root.pem").read_text(),
        "evaluation_time": "2026-11-06T12:00:05Z", "max_source_age_seconds": 3600,
        "max_age_seconds": 300, "clock_skew_seconds": 0, "maximum_accuracy_seconds": 1,
        "max_crl_age_seconds": 3600,
    }
    fixture.sign_source()
    fixture.write_profile()
    return fixture


def _review(fixture):
    return review.review_timestamped_export(fixture.export, fixture.inputs, verifier_profile=fixture.profile_path)


def test_native_timestamp_and_complete_export_verify_without_input_writes(signed_export, capsys):
    export = signed_export
    before = {path: path.read_bytes() for root in (export.export, export.inputs)
              for path in root.rglob("*") if path.is_file()}
    assert review.main(["--package", str(export.export), "--inputs", str(export.inputs),
                        "--profile", str(export.profile_path)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "OBSERVED_ONLY_NOT_OPERATIONALLY_AUTHORIZED"
    evidence = payload["observation"]
    assert evidence["scope"] == "SYNTHETIC_REVIEW_ONLY"
    assert evidence["native_manifest_sha256"] == export.expected_manifest
    assert evidence["timestamp_request_sha256"] == v2.digest(before[export.package / v2.REQUEST_FILE])
    assert evidence["timestamp_response_sha256"] == v2.digest(before[export.package / "rfc3161_timestamp.tsr"])
    assert evidence["crls_sha256"] == v2.digest(before[export.package / v2.CRL_FILE])
    assert evidence["verifier_inputs_sha256"] == v2.digest(export.profile_path.read_bytes())
    assert evidence["evaluated_at"] == "2026-11-06T12:00:05Z"
    assert {path: path.read_bytes() for path in before} == before
    with pytest.raises(ExportInputError, match="^EXPORT_TSA_CRYPTOGRAPHIC_VERIFIER_UNAVAILABLE$"):
        require_operational_timestamp_verifier()


def test_substituted_export_rejected_even_for_unsigned_report(signed_export):
    (signed_export.export / "verification_report.md").write_bytes(b"substituted")
    with pytest.raises(review.ExportTimestampReviewError, match="^TIMESTAMP_REVIEW_EXPORT_BINDING_MISMATCH$"):
        _review(signed_export)


@pytest.mark.parametrize("signed_export", ["invalid_export_signature"], indirect=True)
def test_valid_native_proof_cannot_replace_export_verification(signed_export):
    with pytest.raises(review.ExportTimestampReviewError, match="^TIMESTAMP_REVIEW_EXPORT_VERIFICATION_FAILED$"):
        _review(signed_export)


@pytest.mark.parametrize("fault", ["timestamp_signature", "package_signature", "revoked", "stale", "policy"])
def test_invalid_native_evidence_blocks_complete_export(signed_export, fault):
    fixture = signed_export
    # A broken native engine is a failed baseline, never a successful denial test.
    _review(fixture)
    if fault == "package_signature":
        path = fixture.package / "package_signature.json"
        value = json.loads(path.read_bytes())
        value["signature"] = "0" * 128
        path.write_bytes(v2.canonical(value))
    elif fault == "revoked":
        (fixture.package / v2.CRL_FILE).write_bytes((fixture.vector / "test-revoked.crl.pem").read_bytes())
        fixture.resign()
    elif fault == "timestamp_signature":
        path = fixture.package / "rfc3161_timestamp.tsr"
        response = bytearray(path.read_bytes())
        response[-10] ^= 1
        path.write_bytes(response)
        fixture.resign()
    elif fault == "stale":
        fixture.profile["evaluation_time"] = "2026-11-06T12:06:00Z"
    else:
        fixture.profile["bindings"]["tsa_policy_hash"] = "sha256:" + "0" * 64
    fixture.write_profile()
    if fault in {"timestamp_signature", "revoked", "stale"}:
        imprint = json.loads((fixture.package / "verification_manifest.json").read_bytes())["timestamp_imprint"]
        expected = "TSA_TIMESTAMP_STALE" if fault == "stale" else "TSA_SIGNATURE_CHAIN_IMPRINT_POLICY_FAILED"
        with pytest.raises(TimestampCryptoError, match=f"^{expected}$"):
            inspect_timestamp_temporal(
                response_der=(fixture.package / "rfc3161_timestamp.tsr").read_bytes(),
                request_der=(fixture.package / v2.REQUEST_FILE).read_bytes(),
                expected_imprint=imprint,
                expected_policy_oid=fixture.bindings["tsa_policy_oid"],
                roots_pem=fixture.profile["tsa_roots_pem"].encode("ascii"),
                intermediates_pem=(fixture.package / "tsa_certificate_chain.pem").read_bytes(),
                crls_pem=(fixture.package / v2.CRL_FILE).read_bytes(),
                evaluation_time=datetime.fromisoformat(fixture.profile["evaluation_time"]),
                max_crl_age_seconds=fixture.profile["max_crl_age_seconds"],
                max_age_seconds=fixture.profile["max_age_seconds"],
                clock_skew_seconds=fixture.profile["clock_skew_seconds"],
                maximum_accuracy_seconds=fixture.profile["maximum_accuracy_seconds"],
            )
    with pytest.raises(review.ExportTimestampReviewError, match="^TIMESTAMP_REVIEW_EVIDENCE_DENIED$"):
        _review(fixture)


def test_missing_separate_release_authority(signed_export, monkeypatch):
    monkeypatch.delenv("USBAY_GOVERNANCE_RELEASE_PATH")
    with pytest.raises(review.ExportTimestampReviewError, match="^TIMESTAMP_REVIEW_RELEASE_REQUIRED$"):
        _review(signed_export)


def test_release_cannot_be_taken_from_the_package(signed_export, monkeypatch):
    monkeypatch.setenv("USBAY_GOVERNANCE_RELEASE_PATH", str(signed_export.export / "governance_release.json"))
    with pytest.raises(review.ExportTimestampReviewError, match="^TIMESTAMP_REVIEW_INDEPENDENT_INPUTS_REQUIRED$"):
        _review(signed_export)


def test_caller_cannot_change_tenant_bound_to_the_release(signed_export):
    signed_export.profile["bindings"]["tenant_id"] = "t2"
    signed_export.write_profile()
    with pytest.raises(review.ExportTimestampReviewError, match="^TIMESTAMP_REVIEW_TENANT_MISMATCH$"):
        _review(signed_export)


def test_production_cannot_request_synthetic_review(signed_export, monkeypatch):
    monkeypatch.setenv("USBAY_ENV", "production")
    with pytest.raises(review.ExportTimestampReviewError, match="^TIMESTAMP_REVIEW_SYNTHETIC_CONTEXT_REQUIRED$"):
        _review(signed_export)
