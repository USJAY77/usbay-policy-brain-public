"""Private in-process intake for synthetic Governed Mail order status."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from gateway.request_identity import (
    RequestIdentityError,
    VerifiedRequestIdentity,
    authenticate_gateway_request,
    parse_unique_json_object,
    revalidate_gateway_request_identity,
)
from gateway.request_identity_replay_store import (
    CONFLICT,
    REPLAY,
    RESERVED,
    RequestIdentityReplayStore,
    RequestIdentityReplayStoreError,
)
from governance.durable_authority_registries import (
    IDENTITY,
    AuthorityRegistryError,
    DurableAuthorityRegistry,
)
from governance.hashing import is_sha256_reference, sha256_reference
from governance.offline_order_status_mail import OfflineOrderStatusMail, OrderObservation, Request


AUDIENCE = "usbay.governed_mail"
PURPOSE = "offline_synthetic_order_status_intent"
ENVIRONMENT = "offline_synthetic_intake"
METHOD = "POST"
PATH = "/offline/governed-mail/order-status-intake"


@dataclass(frozen=True)
class IntakeReceipt:
    """Public-safe workflow status without a draft, authority grant, or identity token."""

    decision: str
    reason: str
    action_binding: str | None = None


def intake_action_id(identity: VerifiedRequestIdentity) -> str:
    """Stable internal action label for the same requester and signed request ID."""
    return sha256_reference([
        "usbay.offline_order_status_intake.action.v1",
        identity.tenant_id, identity.caller_scope, identity.request_id,
    ]).removeprefix("sha256:")


def _require_current_window(identity: VerifiedRequestIdentity, now: datetime) -> None:
    if not datetime.fromisoformat(identity.valid_from) <= now < datetime.fromisoformat(identity.valid_until):
        raise RequestIdentityError("REQUEST_IDENTITY_VALIDITY_NOT_CURRENT")


@dataclass(frozen=True)
class OfflineOrderIntake:
    """Harness-provisioned scope and state. No HTTP route or permission issuance."""

    workflow: OfflineOrderStatusMail
    source_message_id: str
    source_message_version: str
    key_config: Path
    registry_path: Path
    replay_path: Path
    replay_store_id: str
    evidence_path: Path | None = None

    def submit(
        self, body: bytes, credential: bytes, *, observations: tuple[OrderObservation, ...],
        review_context_archive: bytes | None = None,
    ) -> IntakeReceipt:
        """Forward a signed intent using observations supplied by the trusted harness."""
        if type(body) is not bytes or type(credential) is not bytes:
            return IntakeReceipt("DENY", "INTAKE_INPUT_INVALID")
        if not is_sha256_reference(self.replay_store_id):
            return IntakeReceipt("DENY", "INTAKE_REPLAY_UNAVAILABLE")
        scope = self.workflow.source_grant.scope
        clock = self.workflow.clock
        try:
            payload = parse_unique_json_object(body, reason_code="REQUEST_IDENTITY_BODY_MALFORMED")
        except RequestIdentityError:
            return IntakeReceipt("DENY", "INTAKE_INPUT_INVALID")
        expected = {
            "tenant_id": scope.tenant,
            "actor_id": scope.requester,
            "intent": "order_status",
            "resource": {
                "mailbox_id": scope.mailbox,
                "order_id": scope.order,
                "message_id": self.source_message_id,
                "message_version": self.source_message_version,
            },
        }
        try:
            registry = DurableAuthorityRegistry(self.registry_path, evidence_path=self.evidence_path)
            verification = {
                "credential_json": credential,
                "request_body_json": payload,
                "method": METHOD,
                "path": PATH,
                "request_key_config_path": self.key_config,
                "authority_registry": registry,
            }
            identity = authenticate_gateway_request(
                **verification, expected_audience=AUDIENCE, expected_purpose=PURPOSE,
                expected_environment=ENVIRONMENT, now=clock(),
            )
            if payload != expected:
                return IntakeReceipt("DENY", "INTAKE_SCOPE_INVALID")
            replay = RequestIdentityReplayStore(
                self.replay_path, timeout_seconds=1.0, expected_store_id=self.replay_store_id,
            )
            with registry.hold_current_event(
                IDENTITY, identity.identity_reference, expected_event_hash=identity.identity_event_hash, clock=clock,
            ) as admitted_at:
                _require_current_window(identity, admitted_at)
                revalidate_gateway_request_identity(identity, **verification, now=admitted_at)
                reservation = replay.reserve(identity, reserved_at=admitted_at.isoformat())
                if reservation.status in (REPLAY, CONFLICT):
                    return IntakeReceipt(
                        "DENY", "INTAKE_REPLAY" if reservation.status == REPLAY else "INTAKE_REPLAY_CONFLICT",
                    )
                if reservation.status != RESERVED:
                    return IntakeReceipt("DENY", "INTAKE_REPLAY_UNAVAILABLE")
                now = clock()
                _require_current_window(identity, now)
                revalidate_gateway_request_identity(identity, **verification, now=now)

            # The workflow takes its simulator lock before reading authority.
            # Release the identity lock before entering that workflow.
            request = Request(scope, intake_action_id(identity), self.source_message_id, self.source_message_version)
            result = self.workflow.prepare(request, observations, review_context_archive=review_context_archive)
            with registry.hold_current_event(
                IDENTITY, identity.identity_reference, expected_event_hash=identity.identity_event_hash, clock=clock,
            ) as released_at:
                _require_current_window(identity, released_at)
                revalidate_gateway_request_identity(identity, **verification, now=released_at)
                if result.prepared is None:
                    return IntakeReceipt("DENY", result.reason)
                return IntakeReceipt("PREPARED", "INTAKE_ORDER_STATUS_PREPARED", result.prepared.binding)
        except RequestIdentityReplayStoreError:
            return IntakeReceipt("DENY", "INTAKE_REPLAY_UNAVAILABLE")
        except (RequestIdentityError, AuthorityRegistryError, ValueError, OSError):
            return IntakeReceipt("DENY", "INTAKE_AUTHENTICATION_FAILED")
