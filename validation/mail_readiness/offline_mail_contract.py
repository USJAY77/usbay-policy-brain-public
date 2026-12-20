"""Fixed synthetic source export and result contract; no execution authority."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
from result_contract import controls_pass, fresh_identity_pass
from execution_boundary import fresh_exec_gate_pass

SCHEMA = 'usbay.offline_mail_validation.v1'
PRODUCT_PATHS = (
    'governance/__init__.py', 'control_plane/__init__.py',
    'security/__init__.py', 'security/runtime_artifact_authority.py',
    'security/runtime_artifact_provenance.py',
    'security/runtime_artifact_package.py',
    'security/deployment_attestation.py',
    'security/node_identity.py',
    'security/tenant_context.py',
    'governance/release_integrity.py',
    'governance/dependencies.py',
    'governance/interfaces.py',
    'governance/mail_draft_preview.py', 'governance/mail_draft_repository.py',
    'governance/mail_draft_review.py', 'governance/mail_preview_access_proposal.py',
    'governance/product_dry_run.py', 'governance/connector_framework.py',
    'governance/human_approval_gate_contract.py', 'control_plane/agent_registry.py',
)
SOURCE_MAP = {name: name for name in PRODUCT_PATHS} | {
    name: 'validation/mail_readiness/' + name
    for name in ('offline_mail_contract.py', 'offline_mail_cases.py', 'result_contract.py', 'execution_boundary.py',
                 'runtime_artifact_contract.py', 'runtime_artifact_cases.py',
                 'runtime_dependencies.py', 'runtime_crypto.lock')
}
CASE_NAMES = (
    'test_preview_is_not_authority', 'test_no_constructor_authority_override',
    'test_bcc_not_disclosed', 'test_html_escapes_content',
    'test_forged_preview_rejected', 'test_changed_content_rejected',
    'test_changed_tenant_rejected', 'test_duplicate_recipient_rejected',
    'test_header_injection_rejected', 'test_repository_cross_tenant_rejected',
    'test_repository_cross_owner_rejected', 'test_stale_snapshot_rejected',
    'test_copied_snapshot_rejected', 'test_tampered_snapshot_rejected',
    'test_render_tenant_mismatch_rejected', 'test_concurrent_cas_has_one_winner',
    'test_complete_hypothesis_never_grants', 'test_stale_hypothesis_stays_blocked',
    'test_missing_source_stays_blocked', 'test_mime_is_deterministic',
)


# This profile is available only after the existing runtime dependency gate.
SIGNED_PRODUCT_PATHS = (
    'gateway/__init__.py',
    'gateway/offline_mail_reviewer.py',
    'gateway/offline_order_intake.py',
    'gateway/request_identity.py',
    'gateway/request_identity_replay_store.py',
    'governance/context_package.py',
    'governance/document_contracts.py',
    'governance/durable_authority_registries.py',
    'governance/execution_contracts.py',
    'governance/hashing.py',
    'governance/offline_order_status_mail.py',
    'governance/order_source_admission.py',
    'security/request_signing.py',
)
SIGNED_TEST_PATHS = (
    'tests/_gateway_request_identity_fixture.py',
    'tests/test_offline_order_status_mail.py',
)
SIGNED_CASE_NAMES = (
    'test_pre_render_withholds_content_without_exact_current_authority',
    'test_authenticated_synthetic_intent_through_preview_and_uncertain_dispatch',
    'test_intake_rejects_resource_and_intent_substitution_before_reservation',
    'test_intake_cannot_create_render_authority_or_recreate_replay_storage',
    'test_intake_withholds_when_replay_commit_acknowledgement_is_uncertain',
    'test_concurrent_intake_instances_forward_only_one_signed_request',
    'test_current_source_checkpoint_cannot_be_substituted_by_a_fresh_signed_version',
    'test_source_expiry_during_assembly_withholds_the_prepared_draft',
    'test_preview_requires_separate_approval_and_exact_credential_purpose',
    'test_preview_revalidates_approval_revoked_after_preparation',
    'test_preview_rejects_credential_replay_and_new_nonce_after_restart',
    'test_preview_cannot_release_with_missing_or_unpinned_replay_storage',
    'test_preview_rechecks_source_revocation_after_audit_commit',
)


def source_map(runtime_artifacts):
    if runtime_artifacts:
        return SOURCE_MAP | {path: path for path in SIGNED_PRODUCT_PATHS + SIGNED_TEST_PATHS}
    return SOURCE_MAP


def case_names(runtime_artifacts):
    return CASE_NAMES + SIGNED_CASE_NAMES if runtime_artifacts else CASE_NAMES


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def preconditions_pass(controls, identity, execution_gate):
    return controls_pass(controls) and fresh_identity_pass(identity) and fresh_exec_gate_pass(execution_gate)


def committed_sources(repository, head, *, runtime_artifacts=False):
    if type(head) is not str or not re.fullmatch('[0-9a-f]{40}', head):
        raise RuntimeError('OFFLINE_MAIL_HEAD_INVALID')
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'GIT_CONFIG_NOSYSTEM': '1',
           'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0'}
    git = ['/usr/bin/git', '-c', 'safe.directory=' + str(repository)]
    result = {}
    for alias, path in source_map(runtime_artifacts).items():
        entry = subprocess.check_output(git + ['ls-tree', '-z', head, '--', path],
                                        cwd=repository, env=env, stderr=subprocess.DEVNULL, timeout=5)
        fields = entry.rstrip(b'\0').split(b'\t')
        if (len(fields) != 2 or fields[1] != path.encode()
                or fields[0].split()[0] != b'100644' or fields[0].split()[1] != b'blob'):
            raise RuntimeError('OFFLINE_MAIL_SOURCE_MODE_INVALID')
        raw = subprocess.check_output(git + ['show', head + ':' + path], cwd=repository,
                                      env=env, stderr=subprocess.DEVNULL, timeout=5)
        if not 0 < len(raw) <= 131072:
            raise RuntimeError('OFFLINE_MAIL_SOURCE_SIZE_INVALID')
        result[alias] = raw
    return result


def binding(head, sources, *, runtime_artifacts=False):
    return {'schema': SCHEMA, 'head': head,
            'files': {name: hashlib.sha256(raw).hexdigest() for name, raw in sorted(sources.items())},
            'cases': list(case_names(runtime_artifacts))}


def stage_source(repository, head, destination, *, runtime_artifacts=False):
    sources = committed_sources(repository, head, runtime_artifacts=runtime_artifacts)
    for name, raw in sources.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    data = binding(head, sources, runtime_artifacts=runtime_artifacts)
    fd = os.open(destination / 'offline-mail-binding.json',
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(canonical(data))
    return data


def verify_staged_source(repository, head, destination, uid, gid, *, runtime_artifacts=False):
    sources = committed_sources(repository, head, runtime_artifacts=runtime_artifacts)
    for name, raw in sources.items():
        path = destination / name
        info = path.lstat()
        if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
                or info.st_uid != uid or info.st_gid != gid or info.st_mode & 0o022
                or path.read_bytes() != raw):
            raise RuntimeError('OFFLINE_MAIL_SOURCE_BINDING_MISMATCH')
    metadata = destination / 'offline-mail-binding.json'
    info = metadata.lstat()
    if (metadata.resolve(strict=True) != metadata or not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid or info.st_gid != gid or info.st_mode & 0o022
            or metadata.read_bytes() != canonical(binding(head, sources, runtime_artifacts=runtime_artifacts))):
        raise RuntimeError('OFFLINE_MAIL_SOURCE_BINDING_MISMATCH')


def verify_payload(root, expected_head, *, runtime_artifacts=False):
    manifest_path = root / 'offline-mail-binding.json'
    raw = manifest_path.read_bytes()
    if len(raw) > 16384:
        raise RuntimeError('OFFLINE_MAIL_BINDING_INVALID')
    manifest = json.loads(raw)
    if (type(expected_head) is not str or not re.fullmatch('[0-9a-f]{40}', expected_head)
            or type(manifest) is not dict or set(manifest) != {'schema', 'head', 'files', 'cases'}
            or manifest['schema'] != SCHEMA or manifest['head'] != expected_head
            or manifest['cases'] != list(case_names(runtime_artifacts)) or type(manifest['files']) is not dict
            or set(manifest['files']) != set(source_map(runtime_artifacts)) or canonical(manifest) != raw):
        raise RuntimeError('OFFLINE_MAIL_BINDING_INVALID')
    expected = set(source_map(runtime_artifacts)) | {'offline-mail-binding.json', 'synthetic.py'}
    directories = {Path(name).parent.as_posix() for name in expected}
    found = set()
    for path in root.rglob('*'):
        if path.is_symlink():
            raise RuntimeError('OFFLINE_MAIL_SOURCE_BINDING_MISMATCH')
        relative = path.relative_to(root).as_posix()
        if path.is_file():
            found.add(relative)
        elif not path.is_dir() or relative not in directories:
            raise RuntimeError('OFFLINE_MAIL_SOURCE_BINDING_MISMATCH')
    if found != expected:
        raise RuntimeError('OFFLINE_MAIL_SOURCE_BINDING_MISMATCH')
    for name, wanted in manifest['files'].items():
        path = root / name
        if (type(wanted) is not str or not re.fullmatch('[0-9a-f]{64}', wanted)
                or not path.is_file() or not 0 < path.stat().st_size <= 131072
                or hashlib.sha256(path.read_bytes()).hexdigest() != wanted):
            raise RuntimeError('OFFLINE_MAIL_SOURCE_BINDING_MISMATCH')
    return hashlib.sha256(raw).hexdigest()


def result_structure_pass(value, source_binding, *, runtime_artifacts=False):
    cases = case_names(runtime_artifacts)
    return (type(source_binding) is str and bool(re.fullmatch('[0-9a-f]{64}', source_binding))
            and type(value) is dict
            and set(value) == {'schema', 'source_binding', 'reports', 'tests_run', 'execution_authorized'}
            and value['schema'] == SCHEMA and value['source_binding'] == source_binding
            and type(value['tests_run']) is int and value['tests_run'] == len(cases)
            and value['execution_authorized'] is False and type(value['reports']) is dict
            and set(value['reports']) == set(cases)
            and all(type(v) is str and v in {'passed', 'failed', 'error', 'skipped'} for v in value['reports'].values()))


def result_pass(value, source_binding, *, runtime_artifacts=False):
    return (result_structure_pass(value, source_binding, runtime_artifacts=runtime_artifacts)
            and all(v == 'passed' for v in value['reports'].values()))


def bounded_result(value, *, runtime_artifacts=False):
    """Diagnostic projection only; never use this projection to accept a run."""
    if type(value) is not dict:
        return {'reported_tests_run': None, 'reports': {}}
    cases = case_names(runtime_artifacts)
    count = value.get('tests_run')
    count = count if type(count) is int and 0 <= count <= len(cases) else None
    reports = value.get('reports')
    outcomes = {}
    if type(reports) is dict:
        for name in cases:
            outcome = reports.get(name)
            if type(outcome) is str and outcome in {'passed', 'failed', 'error', 'skipped'}:
                outcomes[name] = outcome
    return {'reported_tests_run': count, 'reports': outcomes}
