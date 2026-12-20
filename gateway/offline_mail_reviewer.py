"""Adapt one signed, offline Governed Mail read request to a reviewer session."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from gateway.request_identity import (
    RequestIdentityError,
    authenticate_gateway_request,
    parse_unique_json_object,
    revalidate_gateway_request_identity,
)
from gateway.request_identity_replay_store import (
    RESERVED, RequestIdentityReplayStore, RequestIdentityReplayStoreError,
)
from governance.durable_authority_registries import IDENTITY, AuthorityRegistryError, DurableAuthorityRegistry
from governance.hashing import is_sha256_reference, sha256_reference
from governance.offline_order_status_mail import PREVIEW_PURPOSE, ReviewerAuthorityChanged, ReviewerSession
from security.request_signing import RequestSignatureError

AUDIENCE = "usbay.governed_mail"
PURPOSE = "offline_review_document_read"
ENVIRONMENT = "offline"
METHOD = "POST"
PATH = "/offline/governed-mail/review-document"
PREVIEW_ENVIRONMENT = "offline_synthetic_preview"
PREVIEW_PATH = "/offline/governed-mail/review-preview"


@dataclass(frozen=True)
class OfflineReviewerIdentity:
    """Trusted harness configuration for both signed review surfaces."""

    key_config: Path
    registry_path: Path
    replay_path: Path
    replay_store_id: str
    evidence_path: Path | None = None

    def _verifier(self, credential: bytes) -> SignedOfflineReviewer:
        if not is_sha256_reference(self.replay_store_id):
            raise RequestIdentityReplayStoreError("REQUEST_IDENTITY_REPLAY_STORE_INVALID")
        return SignedOfflineReviewer(
            credential, key_config=self.key_config,
            registry=DurableAuthorityRegistry(self.registry_path, evidence_path=self.evidence_path),
            replay_store=RequestIdentityReplayStore(
                self.replay_path, timeout_seconds=1.0, expected_store_id=self.replay_store_id,
            ),
        )

    def authenticate_preview(self, credential: bytes, binding: str, now: datetime) -> ReviewerSession | None:
        return self._verifier(credential)._verify(
            {"preview_binding": binding}, now, purpose=PREVIEW_PURPOSE,
            environment=PREVIEW_ENVIRONMENT, path=PREVIEW_PATH,
        )

    def authenticate_document(self, credential: bytes, binding: str, now: datetime) -> ReviewerSession | None:
        return self._verifier(credential)(binding, now)


class SignedOfflineReviewer:
    """Request-scoped verifier. PATH is a signed identifier; no route is registered."""

    def __init__(
        self, credential: bytes, *, key_config: Path,
        registry: DurableAuthorityRegistry, replay_store: RequestIdentityReplayStore,
    ) -> None:
        self._credential = credential
        self._key_config = key_config
        self._registry = registry
        self._replay_store = replay_store

    def __call__(self, candidate_binding: str, now: datetime) -> ReviewerSession | None:
        return self._verify(
            {"action_binding": candidate_binding}, now, purpose=PURPOSE,
            environment=ENVIRONMENT, path=PATH,
        )

    def _verify(
        self, body: dict[str, str], now: datetime, *, purpose: str, environment: str, path: str,
    ) -> ReviewerSession | None:
        if type(self._credential) is not bytes:
            return None
        credential = parse_unique_json_object(
            self._credential, reason_code="REQUEST_IDENTITY_CREDENTIAL_MALFORMED",
        )
        verification = dict(
            credential_json=credential,
            request_body_json=body,
            method=METHOD,
            path=path,
            request_key_config_path=self._key_config,
            authority_registry=self._registry,
        )
        identity = authenticate_gateway_request(
            **verification, expected_audience=AUDIENCE, expected_purpose=purpose,
            expected_environment=environment, now=now,
        )
        valid_from = datetime.fromisoformat(identity.valid_from)
        valid_until = datetime.fromisoformat(identity.valid_until)
        if not valid_from <= now < valid_until:
            return None
        if self._replay_store.reserve(identity, reserved_at=now.isoformat()).status != RESERVED:
            return None
        session_id = sha256_reference({
            "identity_reference": identity.identity_reference,
            "request_id": identity.request_id,
        }).removeprefix("sha256:")
        @contextmanager
        def release_guard(clock):
            try:
                with self._registry.hold_current_event(
                    IDENTITY, identity.identity_reference,
                    expected_event_hash=identity.identity_event_hash, clock=clock,
                ) as admitted_at:
                    revalidate_gateway_request_identity(
                        identity, **verification, now=admitted_at,
                    )
                    yield admitted_at
                    revalidate_gateway_request_identity(identity, **verification, now=clock())
            except (AuthorityRegistryError, RequestIdentityError, RequestSignatureError) as exc:
                raise ReviewerAuthorityChanged from exc

        return ReviewerSession(
            session_id, identity.tenant_id, identity.actor_id, valid_from, valid_until, release_guard,
        )
