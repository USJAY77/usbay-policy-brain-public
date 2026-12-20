# GitHub Artifact Attestation for Governance Exports

## Synthetic validation and operational inputs

Pushes to `main` run the read-only-permission synthetic check. It uses the
existing release writer in an explicitly test-scoped context, a temporary
release manifest, isolated audit keys and a mock TSA. It invokes the normal
build and verify CLIs in separate processes. The job has no artifact upload or
attestation steps. Its result has no operational release authority.

The operational job is separate and runs only on manual dispatch for `main`.
Both CLI processes pin the signed release and verified source to the workflow
commit via `--expected-git-commit`. Production mode requires independently
provided producer trust and the matching signed runtime artifact, an explicit
pre-issued `USBAY_GOVERNANCE_RELEASE_PATH`, release-signature verification
material, tenant and policy binding, an enrolled activating node, and the audit
signing and verification key registry. An authorized execution also requires
working external timestamp infrastructure, a governed TSA trust configuration
and the existing WORM retention policy. The workflow does not provision these
inputs. The synthetic issuer handoff and read-only pre-issued V2 intake have
their own observation contracts and confer no operational permission.

The operational CLI fails closed on the existing
`EXPORT_TSA_CRYPTOGRAPHIC_VERIFIER_UNAVAILABLE` gate until an independently
authorized native timestamp verifier is integrated into the exporter. Setting
`TSA_MODE=external` selects a transport and cannot satisfy this verifier gate.
The subject allowlist and verification-before-publication conditions remain
required for any future operational integration.

## Local native timestamp review candidate

`python -m audit.export_timestamp_review --package /absolute/export --inputs
/absolute/preissued-v2 --profile /absolute/public-profile.json` composes the
existing export verifier and signed-input V2 observer in an explicit
`USBAY_ENV=test` Git checkout. Set `USBAY_GOVERNANCE_RELEASE_PATH` to an
independently prepared and signed test release outside both input trees. The
public profile must be separate and test-scoped. The existing pre-issued V2
layout and file bounds apply. No TSA transport or publication is invoked.

The V2 `resource_reference` must equal the domain-separated hash of the exact
16-file V1 export inventory, calculated by `export_resource_reference`. The
native imprint also covers the six shared core files and the existing V2
context. The observer verifies the separately pinned signed source and
manifest, request, response, TSA policy, explicit roots, full-chain signed CRLs
and evaluation-time freshness. The full public verifier profile is bound by
digest. V1 verifies its existing ledger, release, tenant, WORM and signature
checks against a private copy, then discards its regenerated report. The native
timestamp is separate evidence covering the exact V1 package, including the
legacy timestamp bytes. Legacy timestamp metadata and both derived reports
confer no trust.

The result is `OBSERVED_ONLY_NOT_OPERATIONALLY_AUTHORIZED`. The supplied
evaluation time is scoped test evidence. Operational clock currentness and
replay, effective TSA/issuer trust, independently verified source provenance and
the production handoff remain required. Native validation requires an existing
approved worker that enforces every resource cap in `audit/rfc3161_crypto.py`.

USBAY tenant audit packages have two provenance layers:

1. USBAY internal cryptographic evidence
2. GitHub Actions artifact attestation

The GitHub attestation proves that the published governance export subjects were produced by the configured GitHub Actions workflow for this repository, at a specific workflow run and commit context. It does not replace USBAY evidence validation.

USBAY internal verification proves tenant binding, release signature validity, immutable ledger continuity, WORM manifest integrity, RFC3161 timestamp integrity, package signature validity, and no-secret-leakage checks.

The attested subject set is intentionally limited to non-secret auditor-facing artifacts:

- `tenant_audit_package_attestation.tar.gz`
- `evidence_index.json`
- `verification_report.md`
- `verification_manifest.json`

The workflow does not attest or upload private keys, approval contents, raw nonces, PEM certificate material, raw audit secrets, or sensitive runtime evidence. The attestation subject archive is built from selected package files only after `python3 -m audit.exporter verify-tenant-package` returns `PASS`.

If package verification fails, the attestation step is skipped by workflow condition and no GitHub build provenance attestation is emitted for that failed package. This preserves fail-closed governance behavior: external build provenance exists only for packages that already passed USBAY internal verification.

Auditors should verify both layers:

- Use GitHub artifact attestation to confirm where and how the export artifacts were built.
- Use `python3 -m audit.exporter verify-tenant-package <package_path>` to verify USBAY tenant evidence, signatures, hashes, RFC3161 timestamp evidence, WORM integrity, and the human-readable report.

GitHub attestation answers “which trusted workflow produced this artifact?” USBAY verification answers “is the governance evidence internally valid, tenant-scoped, signed, timestamped, and fail-closed?”
