import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from audit.export_input_contract import ExportInputError
from audit.release_issuer_intake import OBSERVED, SCHEMA, signature_message, verify_synthetic_release_handoff


def utc(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


class ReleaseIssuerIntakeTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.key = Ed25519PrivateKey.generate()
        self.scope = {
            "issuer_id": "mac-release-probe",
            "tenant_id": "t1",
            "git_commit": "a" * 40,
            "policy_bundle_hash": "b" * 64,
        }
        self.profile = {**self.scope, "public_key": self.key.public_key().public_bytes_raw().hex()}
        self.manifest = json.dumps({k: v for k, v in self.scope.items() if k != "issuer_id"}).encode()
        self.claims = {
            **self.scope,
            "schema": SCHEMA,
            "manifest_sha256": sha256(self.manifest).hexdigest(),
            "issued_at": utc(self.now - timedelta(minutes=5)),
            "expires_at": utc(self.now + timedelta(minutes=5)),
        }

    def envelope(self, claims=None, key=None):
        claims = self.claims if claims is None else claims
        key = self.key if key is None else key
        return json.dumps({"claims": claims, "signature": key.sign(signature_message(claims)).hex()}).encode()

    def verify(self, *, manifest=None, envelope=None, profile=None, now=None):
        return verify_synthetic_release_handoff(
            self.manifest if manifest is None else manifest,
            self.envelope() if envelope is None else envelope,
            pinned_profile=self.profile if profile is None else profile,
            now=self.now if now is None else now,
        )

    def test_pinned_public_key_accepts_only_synthetic_observation(self):
        self.assertEqual(self.verify(), {"status": OBSERVED, "operational_export_authorized": False})

    def test_wrong_signer_and_modified_signature_are_denied(self):
        bad_signature = json.loads(self.envelope())
        bad_signature["signature"] = "0" * 128
        rejected = {
            "wrong_signer": self.envelope(key=Ed25519PrivateKey.generate()),
            "invalid_signature": json.dumps(bad_signature).encode(),
        }
        for case, envelope in rejected.items():
            with self.subTest(case=case), self.assertRaisesRegex(ExportInputError, "^RELEASE_HANDOFF_SIGNATURE_INVALID$"):
                self.verify(envelope=envelope)

    def test_signed_but_out_of_scope_claims_are_denied(self):
        for field, value in {
            "issuer_id": "other-issuer", "tenant_id": "t2",
            "git_commit": "c" * 40, "policy_bundle_hash": "d" * 64,
        }.items():
            with self.subTest(field=field), self.assertRaisesRegex(ExportInputError, "^RELEASE_HANDOFF_SCOPE_MISMATCH$"):
                self.verify(envelope=self.envelope({**self.claims, field: value}))

    def test_altered_manifest_and_signed_wrong_tenant_manifest_are_denied(self):
        with self.assertRaisesRegex(ExportInputError, "^RELEASE_HANDOFF_MANIFEST_HASH_MISMATCH$"):
            self.verify(manifest=self.manifest + b"\n")
        manifest = self.manifest.replace(b'"t1"', b'"t2"')
        with self.assertRaisesRegex(ExportInputError, "^RELEASE_HANDOFF_MANIFEST_SCOPE_MISMATCH$"):
            self.verify(manifest=manifest, envelope=self.envelope({
                **self.claims, "manifest_sha256": sha256(manifest).hexdigest(),
            }))

    def test_expired_future_and_excessively_long_windows_are_denied(self):
        for now in (self.now - timedelta(minutes=6), self.now + timedelta(minutes=5), self.now.replace(tzinfo=None)):
            with self.subTest(now=now), self.assertRaisesRegex(ExportInputError, "^RELEASE_HANDOFF_TIME_INVALID$"):
                self.verify(now=now)
        with self.assertRaisesRegex(ExportInputError, "^RELEASE_HANDOFF_TIME_INVALID$"):
            self.verify(envelope=self.envelope({**self.claims, "expires_at": utc(self.now + timedelta(days=2))}))

    def test_duplicate_json_and_authority_extras_are_denied(self):
        envelope = self.envelope().replace(b'{"claims":', b'{"claims": {}, "claims":', 1)
        with self.assertRaisesRegex(ExportInputError, "^EXPORT_INPUT_JSON_INVALID$"):
            self.verify(envelope=envelope)
        with self.assertRaisesRegex(ExportInputError, "^RELEASE_HANDOFF_ENVELOPE_INVALID$"):
            self.verify(envelope=self.envelope({**self.claims, "operational_export_authorized": True}))

    def test_cli_separates_pinned_profile_from_package_and_rejects_missing_and_symlink(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            inputs = root / "incoming"
            inputs.mkdir()
            profile = root / "pinned.json"
            profile.write_text(json.dumps(self.profile), encoding="utf-8")
            envelope = inputs / "release_issuer_envelope.json"
            envelope.write_bytes(self.envelope())
            manifest = inputs / "governance_release.json"

            def cli(pin=profile):
                run = subprocess.run(
                    [sys.executable, "-m", "audit.release_issuer_intake", "--inputs", str(inputs),
                     "--pinned-profile", str(pin)], check=False, capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(run.stderr, "")
                return run.returncode, json.loads(run.stdout)

            self.assertEqual(cli()[0], 1)
            manifest.write_bytes(self.manifest)
            self.assertEqual(cli(), (0, {"status": OBSERVED, "operational_export_authorized": False}))
            self.assertEqual(cli(inputs / profile.name), (1, {
                "status": "DENY", "reason_code": "RELEASE_HANDOFF_PROFILE_LOCATION_INVALID",
            }))
            manifest.unlink()
            manifest.symlink_to(profile)
            self.assertEqual(cli(), (1, {"status": "DENY", "reason_code": "RELEASE_HANDOFF_INPUT_UNAVAILABLE"}))
