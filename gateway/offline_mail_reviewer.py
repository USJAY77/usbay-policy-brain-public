"""Adapt one signed, offline Governed Mail read request to a reviewer session."""

from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from gateway.request_identity import (
    RequestIdentityError,
    authenticate_gateway_request,
    parse_unique_json_object,
    revalidate_gateway_request_identity,
)
from gateway.request_identity_replay_store import RESERVED, RequestIdentityReplayStore
from governance.durable_authority_registries import IDENTITY, AuthorityRegistryError, DurableAuthorityRegistry
from governance.hashing import sha256_reference
from governance.offline_order_status_mail import ReviewerAuthorityChanged, ReviewerSession
from security.request_signing import (
    RequestSignatureError,
    VerifiedRequestKey,
    verify_request_signature_identity,
)

AUDIENCE = "usbay.governed_mail"
PURPOSE = "offline_review_document_read"
ENVIRONMENT = "offline"
METHOD = "POST"
PATH = "/offline/governed-mail/review-document"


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
        if type(self._credential) is not bytes:
            return None
        credential = parse_unique_json_object(
            self._credential, reason_code="REQUEST_IDENTITY_CREDENTIAL_MALFORMED",
        )
        verification = dict(
            credential_json=credential,
            request_body_json={"action_binding": candidate_binding},
            method=METHOD,
            path=PATH,
            request_key_config_path=self._key_config,
            authority_registry=self._registry,
        )
        identity = authenticate_gateway_request(
            **verification, expected_audience=AUDIENCE, expected_purpose=PURPOSE,
            expected_environment=ENVIRONMENT, now=now,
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
        expected_key = VerifiedRequestKey(
            identity.pubkey_id, identity.public_key_fingerprint, identity.key_config_fingerprint,
        )

        def verify_current_key() -> None:
            if verify_request_signature_identity(credential, self._key_config) != expected_key:
                raise ReviewerAuthorityChanged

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
                    # The key file has its own update path. If it changed during
                    # the commit, keep the admission record and withhold the text.
                    verify_current_key()
            except (AuthorityRegistryError, RequestIdentityError, RequestSignatureError) as exc:
                raise ReviewerAuthorityChanged from exc

        return ReviewerSession(
            session_id, identity.tenant_id, identity.actor_id, valid_from, valid_until, release_guard,
        )
