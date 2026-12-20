"""Shared signed synthetic request fixtures, including for the isolated mail validator."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.request_identity import CANONICALIZATION, CONTRACT_VERSION
from governance.durable_authority_registries import IDENTITY, DurableAuthorityRegistry
from governance.hashing import sha256_reference
from security.request_signing import sign_request_payload


NOW = "2026-10-16T12:00:00Z"
ISSUED = "2026-10-16T11:55:00Z"
EXPIRES = "2026-10-16T13:00:00Z"
VALID_FROM = "2026-10-16T11:59:00Z"
VALID_UNTIL = "2026-10-16T12:04:00Z"
TENANT_REFERENCE = "sha256:" + "1" * 64
ENVIRONMENT_REFERENCE = "sha256:" + "2" * 64
SUBJECT_REFERENCE = "sha256:" + "3" * 64
IDENTITY_REFERENCE = "sha256:" + "4" * 64
PROVENANCE_REFERENCE = "sha256:" + "5" * 64
PUBKEY_ID = "synthetic_gateway_caller_key"
ISSUER_ID = "usbay.synthetic.test-issuer"
AUDIENCE = "usbay.gateway"
PURPOSE = "live_policy_evaluation"
ENVIRONMENT = "test"
METHOD = "POST"
PATH = "/api/governance/live-policy/evaluate"


def _setup(tmp_path: Path) -> dict:
    tmp_path.mkdir(parents=True, exist_ok=True)
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    public_path = tmp_path / "synthetic_request_public.key"
    public_path.write_bytes(public_raw)
    config_path = tmp_path / "request_signing_keys.json"
    config_path.write_text(
        json.dumps(
            {
                "active_keys": [PUBKEY_ID],
                "revoked_keys": [],
                "key_map": {PUBKEY_ID: str(public_path)},
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    fingerprint = "sha256:" + hashlib.sha256(public_raw).hexdigest()
    registry = DurableAuthorityRegistry(
        tmp_path / "caller-authority.jsonl",
        evidence_path=tmp_path / "caller-authority.evidence.jsonl",
    )
    record = {
        "authority_reference": IDENTITY_REFERENCE,
        "tenant_reference": TENANT_REFERENCE,
        "environment_reference": ENVIRONMENT_REFERENCE,
        "subject_reference": SUBJECT_REFERENCE,
        "issued_at": ISSUED,
        "effective_at": ISSUED,
        "expires_at": EXPIRES,
        "revoked": False,
        "current_status": "ENROLLED",
        "provenance_evidence_reference": PROVENANCE_REFERENCE,
        "identity_type": "HTTP_REQUEST_CALLER",
        "issuer_id": ISSUER_ID,
        "request_pubkey_id": PUBKEY_ID,
        "request_public_key_fingerprint": fingerprint,
        "tenant_id": "t1",
        "actor_id": "synthetic-reviewer",
        "audiences": [AUDIENCE],
        "purposes": [PURPOSE],
        "environments": [ENVIRONMENT],
    }
    event = registry.create_authority(IDENTITY, record, timestamp=ISSUED)
    body = {"input": {"operation": "read"}, "tenant_id": "t1", "actor_id": "synthetic-reviewer"}
    credential = {
        "schema_version": CONTRACT_VERSION,
        "canonicalization": CANONICALIZATION,
        "identity_reference": IDENTITY_REFERENCE,
        "tenant_reference": TENANT_REFERENCE,
        "environment_reference": ENVIRONMENT_REFERENCE,
        "subject_reference": SUBJECT_REFERENCE,
        "issuer_id": ISSUER_ID,
        "audience": AUDIENCE,
        "purpose": PURPOSE,
        "environment": ENVIRONMENT,
        "http_method": METHOD,
        "request_path": PATH,
        "request_id": "request-001",
        "correlation_id": "correlation-001",
        "nonce": "nonce-001",
        "valid_from": VALID_FROM,
        "valid_until": VALID_UNTIL,
        "request_body_hash": sha256_reference(body),
    }
    signed = sign_request_payload(credential, private_pem, PUBKEY_ID)
    return {
        "private_pem": private_pem,
        "config_path": config_path,
        "registry": registry,
        "record": record,
        "event": event,
        "body": body,
        "signed": signed,
    }


def _resign(material: dict, **overrides: object) -> None:
    unsigned = {key: value for key, value in material["signed"].items() if key not in {"signature", "signature_alg", "pubkey_id"}}
    unsigned.update(overrides)
    material["signed"] = sign_request_payload(unsigned, material["private_pem"], PUBKEY_ID)
