from datetime import datetime, timezone
from hashlib import sha256
import json
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from audit.export_input_contract import ExportInputError
from audit.preissued_release_proof import (
    MAX_PREDECESSORS, PURPOSE, PROOF_SCHEMA, STATUS_SCHEMA, inspect_preissued_release_proof,
)
from audit.release_issuer_intake import signature_message


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


class PreissuedReleaseProofTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 6, 14, 20, tzinfo=timezone.utc)
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes_raw()
        history_scope = {"tenant_id": "t1", "repository": "USJAY77/usbay-policy-brain-public"}
        checkpoint = encode({**history_scope, "release_id": "checkpoint"})
        self.predecessor = {
            **history_scope, "release_id": "previous",
            "previous_release_hash": sha256(checkpoint).hexdigest(),
        }
        self.predecessors = (encode(self.predecessor), checkpoint)
        self.manifest = {
            "tenant_id": "t1",
            "git_commit": "a" * 40,
            "policy_bundle_hash": "b" * 64,
            "release_id": "release-1",
            "previous_release_hash": sha256(self.predecessors[0]).hexdigest(),
        }
        self.scope = {
            "issuer_id": "synthetic-mac-issuer",
            "repository": "USJAY77/usbay-policy-brain-public",
            **self.manifest,
            "manifest_sha256": sha256(encode(self.manifest)).hexdigest(),
            "lineage_checkpoint_sha256": sha256(checkpoint).hexdigest(),
        }
        self.claims = {
            **self.scope,
            "schema": PROOF_SCHEMA,
            "purpose": PURPOSE,
            "issuer_key_sha256": sha256(public).hexdigest(),
            "issued_at": "2026-12-06T14:00:00Z",
            "expires_at": "2026-12-06T15:00:00Z",
        }
        self.status = {
            **{name: self.scope[name] for name in ("issuer_id", "tenant_id", "repository", "git_commit")},
            "schema": STATUS_SCHEMA,
            "issuer_key_sha256": self.claims["issuer_key_sha256"],
            "status": "ACTIVE",
            "observed_at": "2026-12-06T14:19:00Z",
            "expires_at": "2026-12-06T14:24:00Z",
        }
        self.pins = {
            **self.scope,
            "issuer_public_key": public.hex(),
            "issuer_status_sha256": sha256(encode(self.status)).hexdigest(),
        }

    def observe(self, *, claims=None, status=None, pins=None, manifest=None, key=None, now=None, predecessors=None):
        claims = self.claims if claims is None else claims
        key = self.key if key is None else key
        proof = encode({"claims": claims, "signature": key.sign(signature_message(claims)).hex()})
        return inspect_preissued_release_proof(
            encode(self.manifest if manifest is None else manifest),
            proof,
            encode(self.status if status is None else status),
            predecessor_manifests=self.predecessors if predecessors is None else predecessors,
            pins=self.pins if pins is None else pins,
            now=self.now if now is None else now,
        )

    def assert_status_denied(self, reason, **changes):
        status = {**self.status, **changes}
        trusted = {**self.pins, "issuer_status_sha256": sha256(encode(status)).hexdigest()}
        with self.assertRaisesRegex(ExportInputError, f"^{reason}$"):
            self.observe(status=status, pins=trusted)

    def test_exact_inputs_are_observed_without_export_authority(self):
        self.assertEqual(self.observe(), {
            "status": "SYNTHETIC_PREISSUED_RELEASE_VERIFIED",
            "manifest_sha256": self.pins["manifest_sha256"],
            "issuer_status_sha256": self.pins["issuer_status_sha256"],
            "lineage_checkpoint_sha256": self.pins["lineage_checkpoint_sha256"],
            "verified_predecessor_count": 2,
            "operational_export_authorized": False,
        })

    def test_wrong_signer_and_key_substitution_are_denied(self):
        different_key = Ed25519PrivateKey.generate()
        with self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_SIGNATURE_INVALID$"):
            self.observe(key=different_key)
        with self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_SCOPE_MISMATCH$"):
            self.observe(pins={**self.pins, "issuer_public_key": different_key.public_key().public_bytes_raw().hex()})

    def test_signed_changes_to_pins_are_denied(self):
        for field, value in {
            "tenant_id": "t2", "repository": "USJAY77/other", "git_commit": "d" * 40,
            "policy_bundle_hash": "d" * 64, "release_id": "release-2", "previous_release_hash": "d" * 64,
        }.items():
            with self.subTest(field=field), self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_SCOPE_MISMATCH$"):
                self.observe(claims={**self.claims, field: value})
        with self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_PROOF_INVALID$"):
            self.observe(claims={**self.claims, "purpose": "deploy"})

    def test_missing_and_forged_intake_pins_are_denied(self):
        pins = dict(self.pins)
        pins.pop("issuer_status_sha256")
        with self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_PIN_INVALID$"):
            self.observe(pins=pins)
        with self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_STATUS_DIGEST_MISMATCH$"):
            self.observe(status={**self.status, "expires_at": "2026-12-06T14:25:00Z"})

    def test_pinned_revoked_unknown_and_out_of_scope_status_are_denied(self):
        for label in ("REVOKED", "UNKNOWN"):
            with self.subTest(label=label):
                self.assert_status_denied("PREISSUED_RELEASE_ISSUER_NOT_ACTIVE", status=label)
        self.assert_status_denied("PREISSUED_RELEASE_STATUS_SCOPE_MISMATCH", repository="USJAY77/other")

    def test_release_and_status_freshness_are_independent(self):
        for issued, expires in (
            ("2026-12-06T13:00:00Z", "2026-12-06T14:20:00Z"),
            ("2026-12-06T14:21:00Z", "2026-12-06T15:00:00Z"),
            ("2026-12-06T14:00:00Z", "2026-12-07T15:00:00Z"),
        ):
            with self.subTest(window=(issued, expires)), self.assertRaisesRegex(
                ExportInputError, "^PREISSUED_RELEASE_PROOF_TIME_INVALID$",
            ):
                self.observe(claims={**self.claims, "issued_at": issued, "expires_at": expires})
        self.assert_status_denied("PREISSUED_RELEASE_STATUS_STALE", expires_at="2026-12-06T14:20:00Z")
        self.assert_status_denied("PREISSUED_RELEASE_STATUS_STALE", expires_at="2026-12-06T14:25:00Z")

    def test_manifest_digest_and_contents_must_both_match(self):
        changed = {**self.manifest, "previous_release_hash": "d" * 64}
        with self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_MANIFEST_DIGEST_MISMATCH$"):
            self.observe(manifest=changed)
        digest = sha256(encode(changed)).hexdigest()
        with self.assertRaisesRegex(ExportInputError, "^PREISSUED_RELEASE_MANIFEST_SCOPE_MISMATCH$"):
            self.observe(manifest=changed, claims={**self.claims, "manifest_sha256": digest},
                         pins={**self.pins, "manifest_sha256": digest})

    def test_lineage_requires_the_pinned_checkpoint_and_exact_order(self):
        cases = {
            "missing_checkpoint": (self.predecessors[:1], "CHECKPOINT_MISSING"),
            "wrong_order": (self.predecessors[::-1], "DIGEST_MISMATCH"),
            "changed_checkpoint": ((self.predecessors[0], self.predecessors[1] + b"\n"), "DIGEST_MISMATCH"),
            "trailing_input": ((*self.predecessors, b"{}"), "TRAILING_INPUT"),
            "oversize_chain": ((b"{}",) * (MAX_PREDECESSORS + 1), "INVALID"),
        }
        for case, (predecessors, reason) in cases.items():
            with self.subTest(case=case), self.assertRaisesRegex(ExportInputError, f"^PREISSUED_RELEASE_LINEAGE_{reason}$"):
                self.observe(predecessors=predecessors)

    def test_lineage_rejects_an_out_of_scope_or_duplicate_release_with_matching_hashes(self):
        for changes, reason in (({"tenant_id": "t2"}, "SCOPE_MISMATCH"), ({"release_id": "release-1"}, "INVALID")):
            with self.subTest(reason=reason):
                previous = encode({**self.predecessor, **changes})
                previous_hash = sha256(previous).hexdigest()
                manifest = {**self.manifest, "previous_release_hash": previous_hash}
                new_scope = {"previous_release_hash": previous_hash, "manifest_sha256": sha256(encode(manifest)).hexdigest()}
                with self.assertRaisesRegex(ExportInputError, f"^PREISSUED_RELEASE_LINEAGE_{reason}$"):
                    self.observe(
                        predecessors=(previous, self.predecessors[1]), manifest=manifest,
                        claims={**self.claims, **new_scope}, pins={**self.pins, **new_scope},
                    )
