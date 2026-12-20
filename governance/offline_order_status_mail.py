"""Synthetic order-status workflow with an offline-only dispatch simulator.

Requests carry no grants. The trusted local harness supplies observations,
clock, and independently provisioned source, render and preview authority.
Optional package text is for review in that harness, and has no role in drafting
or dispatch authority.
No mailbox, provider or delivery adapter exists.
"""
from __future__ import annotations

from contextlib import AbstractContextManager, ExitStack, closing, contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
from html import escape
from pathlib import Path
import re
import sqlite3
from typing import TYPE_CHECKING, Callable

from governance.connector_framework import sha256_payload
from governance.context_package import ContextDocument, ContextPackageError, inspect_zip
from governance.document_contracts import ALLOWED_DOCUMENT_CLASSIFICATIONS
from governance.durable_authority_registries import (
    AuthorityRegistryError, DurableAuthorityRegistry, HUMAN_APPROVAL, VALID,
)
from governance.hashing import is_sha256_reference, sha256_reference
from governance.mail_draft_review import MailAttachment, MailDraft, bind_mail_draft
from governance.order_source_admission import OrderSourceAdmission, OrderSourceEvidenceError
from governance.product_dry_run import DryRunGrant

if TYPE_CHECKING:
    from gateway.offline_mail_reviewer import OfflineReviewerIdentity


REVIEW_REASON_LABELS = {
    "ACTION_ALREADY_ATTEMPTED": "This request was already attempted. Inspect the prior outcome.",
    "ORDER_OBSERVATION_MISSING": "No order observation matches the authorized scope.",
    "ORDER_OBSERVATION_TIME_MISSING": "The order observation has no valid timestamp.",
    "ORDER_OBSERVATION_IN_FUTURE": "The order observation is dated in the future.",
    "ORDER_OBSERVATION_STALE": "The order observation is too old.",
    "ORDER_OBSERVATION_INVALID": "The order observation has an invalid status or version.",
    "ORDER_OBSERVATION_CONFLICT": "Current order observations disagree.",
    "REVIEW_CONTEXT_ARCHIVE_MISSING": "The required review context is missing.",
    "REVIEW_CONTEXT_DOCUMENT_MISSING": "The required review document is missing.",
    "TIMEOUT": "The simulated attempt timed out. Acceptance and confirmation are unknown.",
}


class OrderStatus(str, Enum):
    PROCESSING = "processing"
    SHIPPED = "shipped"
    DELIVERED = "delivered"


class Simulation(str, Enum):
    CONFIRMED = "CONFIRMED"
    ACCEPTED = "ACCEPTED"
    TIMEOUT = "TIMEOUT"


@dataclass(frozen=True)
class Scope:
    tenant: str
    requester: str
    agent: str
    mailbox: str
    order: str
    recipient: str
    source: str
    policy: str


@dataclass(frozen=True)
class Request:
    scope: Scope
    action_id: str
    message_id: str
    message_version: str
    inbound_text: str = field(default="", repr=False, compare=False)


@dataclass(frozen=True)
class OrderObservation:
    scope: Scope
    version: str
    observed_at: datetime | None
    status: OrderStatus
    classification: str | None = None
    buyer: str | None = None
    supplier: str | None = None
    source_credential: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class SourceGrant:
    grant_id: str
    scope: Scope
    issued_at: datetime
    expires_at: datetime


DISCLOSURE_SCHEMA = "usbay.offline_disclosure.v1"
RENDER_PURPOSE = "render_order_status"
PREVIEW_PURPOSE = "offline_review_preview_release"
RENDER_ENVIRONMENT = sha256_reference([DISCLOSURE_SCHEMA, "synthetic-only"])
RENDER_CLASSIFICATION = "INTERNAL"


def render_binding(
    request: Request, observation: OrderObservation, *, sender: str,
    source_grant_id: str, policy_hash: str,
) -> str:
    """Canonical approval target for one synthetic template and exact source fact."""
    return sha256_reference({
        "schema": DISCLOSURE_SCHEMA, "purpose": RENDER_PURPOSE,
        "template": "order_status.v2", "scope": asdict(request.scope),
        "action": request.action_id, "message": request.message_id,
        "message_version": request.message_version, "sender": sender,
        "source_grant_id": source_grant_id, "source_version": observation.version,
        "observed_at": observation.observed_at.isoformat(),
        "status": observation.status.value, "classification": observation.classification,
        "buyer": observation.buyer, "supplier": observation.supplier, "policy_hash": policy_hash,
    })


@dataclass(frozen=True)
class OrderStatusDisclosure:
    """Read-only access to the harness's independently provisioned synthetic approvals."""

    registry_path: Path
    policy_hash: str
    evidence_path: Path | None = None

    def hold_render(self, binding: str, scope: Scope, clock: Callable[[], datetime]):
        return self.hold_approval(binding, scope, scope.requester, RENDER_PURPOSE, clock)

    @contextmanager
    def hold_approval(
        self, binding: str, scope: Scope, actor: str, purpose: str, clock: Callable[[], datetime],
    ):
        registry = DurableAuthorityRegistry(self.registry_path, evidence_path=self.evidence_path)
        authority = sha256_reference([DISCLOSURE_SCHEMA, "approval", binding])
        subject = sha256_reference([DISCLOSURE_SCHEMA, "subject", scope.tenant, actor])
        resolved = registry.resolve_human_approval(
            authority, tenant_reference=sha256_reference([DISCLOSURE_SCHEMA, "tenant", scope.tenant]),
            environment_reference=RENDER_ENVIRONMENT, policy_reference=sha256_reference(scope.policy),
            policy_hash=self.policy_hash, subject_reference=subject, now=clock(),
        )
        if resolved["status"] != VALID:
            raise AuthorityRegistryError("DISCLOSURE_AUTHORITY_REQUIRED")
        record = next((
            item for item in registry.current_authority_records(HUMAN_APPROVAL)
            if item["authority_reference"] == authority and item["record_hash"] == resolved["record_hash"]
        ), None)
        if record is None or (
            record.get("disclosure_schema") != DISCLOSURE_SCHEMA
            or record.get("disclosure_purpose") != purpose
            or record.get("disclosure_binding") != binding
            or record.get("subject_reference") != subject
            or record.get("current_status") != "APPROVED"
            or not record.get("expires_at")
        ):
            raise AuthorityRegistryError("DISCLOSURE_AUTHORITY_REQUIRED")
        expires = datetime.fromisoformat(record["expires_at"].replace("Z", "+00:00"))
        with registry.hold_current_event(
            HUMAN_APPROVAL, authority, expected_event_hash=resolved["event_hash"], clock=clock,
        ) as admitted_at:
            yield admitted_at, resolved["event_hash"]
            if clock() >= expires:
                raise AuthorityRegistryError("DISCLOSURE_AUTHORITY_REQUIRED")


@dataclass(frozen=True)
class ReviewContextGrant:
    """Offline harness authority for one document on one exact review request."""

    grant_id: str
    request: Request
    reviewer: str
    archive_sha256: str
    document_path: str
    issued_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class ReviewContext:
    grant_id: str
    archive_sha256: str
    path: str
    document_sha256: str
    reviewer: str = field(repr=False)

    def evidence(self) -> dict:
        return {
            "grant_id": self.grant_id,
            "archive_sha256": self.archive_sha256,
            "path": self.path,
            "document_sha256": self.document_sha256,
        }


@dataclass(frozen=True)
class ReviewerSession:
    """Verified reviewer identity fixture supplied by the offline harness."""

    session_id: str
    tenant: str
    reviewer: str
    issued_at: datetime
    expires_at: datetime
    release_guard: Callable[[Callable[[], datetime]], AbstractContextManager[datetime]] | None = field(
        default=None, repr=False, compare=False,
    )


class ReviewerAuthorityChanged(RuntimeError):
    """The reviewer identity could not be pinned for a release admission."""


@dataclass(frozen=True)
class SimulationGrant:
    grant_id: str
    binding: str
    issued_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class PreparedMail:
    """Trusted harness object. Present content only through a release method."""

    scope: Scope
    draft: MailDraft = field(repr=False)
    binding: str
    observation: OrderObservation
    source_grant_id: str
    render_approval_event: str
    source_provenance: str
    review_context: ReviewContext | None = None

    def _review_card(self) -> dict:
        return {
            "claim": self.observation.status.value,
            "source": self.scope.source,
            "source_version": self.observation.version,
            "observed_at": self.observation.observed_at.isoformat(),
            "policy": self.scope.policy,
            "source_grant_id": self.source_grant_id,
            "intended_action": "SIMULATE_ORDER_STATUS_MAIL",
            "recipient": self.scope.recipient,
            "action_binding": self.binding,
            **({"review_context": self.review_context.evidence()} if self.review_context else {}),
        }


@dataclass(frozen=True)
class Result:
    decision: str
    reason: str
    prepared: PreparedMail | None = None
    attempted: bool = False
    accepted: str = "NOT_ATTEMPTED"
    confirmed: str = "NOT_ATTEMPTED"
    previous_outcome: Simulation | None = None
    review_document: ContextDocument | None = field(default=None, repr=False)

    def review_card(self) -> dict:
        return {
            **({"action_binding": self.prepared.binding} if self.prepared is not None else {}),
            "decision": self.decision,
            "reason": self.reason,
            "attempted": self.attempted,
            "accepted": self.accepted,
            "confirmed": self.confirmed,
            "previous_outcome": self.previous_outcome.value if self.previous_outcome else None,
            "next_action": self._next_action(),
        }

    def render_review_html(self) -> str:
        """Render only workflow state. Draft presentation requires release_preview."""
        return self._render_review_html()

    def _render_review_html(self, preview: PreparedMail | None = None) -> str:
        card = self.review_card() | (preview._review_card() if preview is not None else {})
        source_fields = (
            ("Order status", "claim"),
            ("Source", "source"),
            ("Source version", "source_version"),
            ("Observed at", "observed_at"),
        )
        source = "".join(
            f"<dt>{label}</dt><dd>{escape(card.get(key, 'UNKNOWN'))}</dd>"
            for label, key in source_fields
        )
        reason = escape(card["reason"])
        reason_label = REVIEW_REASON_LABELS.get(card["reason"])
        if reason_label is not None:
            reason = f"{escape(reason_label)} <code>{reason}</code>"

        draft = ""
        if preview is not None:
            draft = (
                "<h2>Draft</h2><dl>"
                f"<dt>To</dt><dd>{escape(card['recipient'])}</dd>"
                f"<dt>Subject</dt><dd>{escape(preview.draft.subject)}</dd></dl>"
                f"<pre>{escape(preview.draft.body.decode('utf-8', errors='replace'))}</pre>"
            )
        previous = ""
        if card["previous_outcome"] is not None:
            previous = f"<p>Previous simulation outcome: {escape(card['previous_outcome'])}</p>"

        return (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" '
            'content="default-src \'none\'; base-uri \'none\'; form-action \'none\'; sandbox">'
            '<meta name="referrer" content="no-referrer">'
            '<title>Governed Mail review</title></head><body><main>'
            '<h1>Governed Mail review</h1><p>Offline simulation</p>'
            f"<p>Decision: {escape(card['decision'])}</p><p>Reason: {reason}</p>"
            f"<h2>Order evidence</h2><dl>{source}</dl>{draft}"
            "<h2>Send status for this result</h2><dl>"
            f"<dt>Attempt</dt><dd>{'ATTEMPTED' if card['attempted'] else 'NOT_ATTEMPTED'}</dd>"
            f"<dt>Acceptance</dt><dd>{escape(card['accepted'])}</dd>"
            f"<dt>Confirmation</dt><dd>{escape(card['confirmed'])}</dd>"
            f"</dl>{previous}</main></body></html>"
        )

    def _next_action(self) -> str:
        if self.decision == "PREPARED":
            return "REVIEW_EXACT_DRAFT"
        if self.attempted or self.previous_outcome is not None:
            return "INSPECT_SIMULATION_EVIDENCE"
        return "NO_EXECUTION"


@dataclass(frozen=True)
class PreviewRelease:
    decision: str
    reason: str
    html: bytes | None = field(default=None, repr=False)


@dataclass(frozen=True)
class DocumentRelease:
    decision: str
    reason: str
    review_document: ContextDocument | None = field(default=None, repr=False)
    review_release_id: int | None = None


def preview_binding(prepared: PreparedMail, reviewer: str, html: bytes, policy_hash: str) -> str:
    """Exact approval and credential target for one HTML presentation."""
    scope = prepared.scope
    return sha256_reference({
        "schema": DISCLOSURE_SCHEMA, "purpose": PREVIEW_PURPOSE, "tenant": scope.tenant,
        "reviewer": reviewer, "recipient": scope.recipient, "source": scope.source,
        "source_version": prepared.observation.version, "classification": prepared.observation.classification,
        "policy_hash": policy_hash, "action_binding": prepared.binding,
        "media_type": "text/html; charset=utf-8", "html_sha256": hashlib.sha256(html).hexdigest(),
    })


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _valid_window(issued: datetime, expires: datetime, now: datetime) -> bool:
    return all(
        isinstance(value, datetime) and value.utcoffset() is not None
        for value in (issued, expires, now)
    ) and issued <= now < expires


def _identifier(value: str) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", value) is not None


def _synthetic_address(value: str) -> bool:
    if not isinstance(value, str):
        return False
    local, separator, domain = value.partition("@")
    return (separator == "@" and domain == "example.invalid" and len(local) <= 64
            and re.fullmatch(r"[a-z0-9_+-]+(?:\.[a-z0-9_+-]+)*", local) is not None)


def _text_tuple(values: object) -> tuple[str, ...] | None:
    if type(values) is not tuple or any(type(item) is not str for item in values):
        return None
    return values


def _scope_snapshot(scope: object) -> tuple[str, ...] | None:
    if type(scope) is not Scope:
        return None
    values = (
        scope.tenant, scope.requester, scope.agent, scope.mailbox, scope.order,
        scope.recipient, scope.source, scope.policy,
    )
    if any(type(value) is not str for value in values):
        return None
    return values


def _draft_snapshot(draft: object) -> tuple | None:
    if type(draft) is not MailDraft or type(draft.body) is not bytes or type(draft.attachments) is not tuple:
        return None
    texts = (
        draft.mailbox_id, draft.source_message_id, draft.source_message_version,
        draft.from_identity, draft.subject, draft.action_type,
    )
    if any(type(value) is not str for value in texts):
        return None
    recipients = []
    for group in (draft.to, draft.cc, draft.bcc):
        snapped = _text_tuple(group)
        if snapped is None:
            return None
        recipients.append(snapped)
    attachments = []
    for attachment in draft.attachments:
        if (type(attachment) is not MailAttachment or type(attachment.filename) is not str
                or type(attachment.content) is not bytes):
            return None
        attachments.append((attachment.filename, attachment.content))
    return (texts, tuple(recipients), draft.body, tuple(attachments))


def _datetime_snapshot(value: object) -> tuple[int, ...] | None:
    if type(value) is not datetime or type(value.tzinfo) is not timezone:
        return None
    offset = value.tzinfo.utcoffset(value)
    if type(offset) is not timedelta:
        return None
    return (
        value.year, value.month, value.day, value.hour, value.minute, value.second,
        value.microsecond, value.fold, offset.days, offset.seconds, offset.microseconds,
    )


def _observation_snapshot(observation: object) -> tuple | None:
    if type(observation) is not OrderObservation or type(observation.version) is not str:
        return None
    scope = _scope_snapshot(observation.scope)
    observed = _datetime_snapshot(observation.observed_at)
    if (scope is None or observed is None or type(observation.status) is not OrderStatus
            or type(observation.status.value) is not str):
        return None
    if any(type(value) is not str for value in (observation.classification, observation.buyer, observation.supplier)):
        return None
    if observation.source_credential is not None and type(observation.source_credential) is not bytes:
        return None
    return (
        scope, observation.version, observed, observation.status.value,
        observation.classification, observation.buyer, observation.supplier, observation.source_credential,
    )


def _prepared_snapshot(prepared: object) -> tuple | None:
    """Return plain values only after every nested type is exact."""
    if type(prepared) is not PreparedMail:
        return None
    scope = _scope_snapshot(prepared.scope)
    draft = _draft_snapshot(prepared.draft)
    observation = _observation_snapshot(prepared.observation)
    if (scope is None or draft is None or observation is None or type(prepared.binding) is not str
            or type(prepared.source_grant_id) is not str
            or not is_sha256_reference(prepared.render_approval_event)
            or not is_sha256_reference(prepared.source_provenance)):
        return None
    review_context = prepared.review_context
    context_snapshot = None
    if review_context is not None:
        if type(review_context) is not ReviewContext:
            return None
        context_snapshot = (
            review_context.grant_id, review_context.archive_sha256, review_context.path,
            review_context.document_sha256, review_context.reviewer,
        )
        if any(type(value) is not str for value in context_snapshot):
            return None
    return (prepared.binding, scope, draft, observation, prepared.source_grant_id,
            prepared.render_approval_event, prepared.source_provenance, context_snapshot)


class OfflineOrderStatusMail:
    def __init__(
        self, database: Path, *, source_grant: SourceGrant, sender: str,
        max_age: timedelta, escalation_enabled: bool = False,
        clock: Callable[[], datetime] = _utc_now,
        review_context_grant: ReviewContextGrant | None = None,
        disclosure: OrderStatusDisclosure | None = None,
        review_identity: OfflineReviewerIdentity | None = None,
        source_admission: OrderSourceAdmission | None = None,
    ):
        if (not _synthetic_address(sender) or not _identifier(source_grant.grant_id)
                or max_age <= timedelta(0) or type(escalation_enabled) is not bool):
            raise ValueError("INVALID_SYNTHETIC_CONFIGURATION")
        self.database = database
        self.source_grant = source_grant
        self.sender = sender
        self.max_age = max_age
        self.escalation_enabled = escalation_enabled
        self.clock = clock
        self.review_context_grant = review_context_grant
        self._disclosure = disclosure
        self._review_identity = review_identity
        self._source_admission = source_admission

    @staticmethod
    def initialize(database: Path) -> None:
        """Provision simulator state exactly once, refusing an existing file."""
        with database.open("xb"):
            pass
        with closing(sqlite3.connect(database)) as db, db:
            db.executescript("""
                BEGIN;
                CREATE TABLE simulation_control (
                    id INTEGER PRIMARY KEY CHECK(id = 1),
                    stopped INTEGER NOT NULL CHECK(stopped IN (0, 1))
                );
                INSERT INTO simulation_control VALUES (1, 0);
                CREATE TABLE simulation_revocations (
                    grant_hash TEXT PRIMARY KEY NOT NULL
                );
                CREATE TABLE preview_releases (
                    release_key TEXT PRIMARY KEY NOT NULL,
                    preview_binding TEXT NOT NULL,
                    approval_event TEXT NOT NULL,
                    session_hash TEXT NOT NULL,
                    admitted_at TEXT NOT NULL
                );
                CREATE TABLE simulated_order_mail (
                    attempt_hash TEXT PRIMARY KEY NOT NULL,
                    action_binding TEXT NOT NULL,
                    source_hash TEXT NOT NULL,
                    source_grant_hash TEXT NOT NULL,
                    dispatch_grant_hash TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    attempted_at TEXT NOT NULL,
                    accepted_at TEXT,
                    confirmed_at TEXT,
                    outcome TEXT NOT NULL CHECK(outcome IN ('CONFIRMED', 'ACCEPTED', 'TIMEOUT'))
                );
                COMMIT;
            """)

    def _connect(self):
        return sqlite3.connect(self.database.absolute().as_uri() + "?mode=rw", uri=True)

    def _unknown(self, reason: str) -> Result:
        decision = "ESCALATE_GOVERNANCE" if self.escalation_enabled else "UNKNOWN"
        return Result(decision, reason)

    def _prepare(
        self, request: Request, observations: tuple[OrderObservation, ...],
        now: datetime, db: sqlite3.Connection,
        review_context_archive: bytes | None,
        *,
        session: ReviewerSession | None = None,
    ) -> Result:
        if type(request) is not Request or _scope_snapshot(request.scope) is None:
            reason = "REVIEW_CONTEXT_GRANT_INVALID" if self.review_context_grant else "SOURCE_SCOPE_INVALID"
            return Result("DENY", reason)
        if type(observations) is not tuple or any(
            type(item) is not OrderObservation or _scope_snapshot(item.scope) is None for item in observations
        ):
            return self._unknown("ORDER_OBSERVATION_INVALID")
        grant = self.source_grant
        scope = request.scope
        identifiers = (
            scope.tenant, scope.requester, scope.agent, scope.mailbox, scope.order,
            scope.source, scope.policy, request.action_id, request.message_id, request.message_version,
        )
        if (scope != grant.scope or not all(type(value) is str and _identifier(value) for value in identifiers)
                or not _synthetic_address(scope.recipient)
                or not _valid_window(grant.issued_at, grant.expires_at, now)
                or self._revoked(db, grant.grant_id)):
            return Result("DENY", "SOURCE_SCOPE_INVALID")

        matches = [item for item in observations if item.scope == scope]
        if not matches:
            return self._unknown("ORDER_OBSERVATION_MISSING")
        if any(_datetime_snapshot(item.observed_at) is None for item in matches):
            return self._unknown("ORDER_OBSERVATION_TIME_MISSING")
        if any(item.observed_at > now for item in matches):
            return self._unknown("ORDER_OBSERVATION_IN_FUTURE")
        if any(now - item.observed_at > self.max_age for item in matches):
            return self._unknown("ORDER_OBSERVATION_STALE")
        if any(type(item.status) is not OrderStatus or type(item.version) is not str
               or not _identifier(item.version) for item in matches):
            return self._unknown("ORDER_OBSERVATION_INVALID")
        if any(
            type(item.classification) is not str
            or item.classification not in ALLOWED_DOCUMENT_CLASSIFICATIONS
            or item.classification != RENDER_CLASSIFICATION
            or type(item.buyer) is not str or not _synthetic_address(item.buyer)
            or type(item.supplier) is not str or not _synthetic_address(item.supplier)
            for item in matches
        ):
            return Result("DENY", "ORDER_DISCLOSURE_CLASSIFICATION_OR_PARTY_INVALID")
        snapshots = {_observation_snapshot(item) for item in matches}
        if None in snapshots:
            return self._unknown("ORDER_OBSERVATION_INVALID")
        if len(snapshots) != 1:
            return self._unknown("ORDER_OBSERVATION_CONFLICT")
        observation = matches[0]
        if (observation.buyer != scope.recipient or observation.supplier != self.sender
                or observation.buyer == observation.supplier):
            return Result("DENY", "ORDER_DISCLOSURE_PARTY_MISMATCH")
        try:
            with self._hold_source(observation) as provenance:
                return self._prepare_verified(
                    request, observation, now, db, review_context_archive, session, provenance,
                )
        except OrderSourceEvidenceError:
            return Result("DENY", "SOURCE_OBSERVATION_UNVERIFIED")

    def _hold_source(self, observation: OrderObservation):
        source = self._source_admission
        if type(source) is not OrderSourceAdmission:
            raise OrderSourceEvidenceError
        return source.hold_current(observation, self.clock, max_age=self.max_age)

    def _prepare_verified(
        self, request: Request, observation: OrderObservation, now: datetime,
        db: sqlite3.Connection, review_context_archive: bytes | None,
        session: ReviewerSession | None, provenance: str,
    ) -> Result:
        scope = request.scope
        grant = self.source_grant
        review_context = None
        document = None
        context_grant = self.review_context_grant
        if context_grant is None:
            if review_context_archive is not None or session is not None:
                return Result("DENY", "REVIEW_CONTEXT_GRANT_MISSING")
        else:
            if (
                not _identifier(context_grant.grant_id)
                or context_grant.grant_id == grant.grant_id
                or not _identifier(context_grant.reviewer)
                or context_grant.reviewer in (scope.requester, scope.agent)
                or type(request) is not Request
                or request != context_grant.request
                or not _valid_window(context_grant.issued_at, context_grant.expires_at, now)
                or self._revoked(db, context_grant.grant_id)
            ):
                return Result("DENY", "REVIEW_CONTEXT_GRANT_INVALID")
            if session is not None and (
                not _identifier(session.session_id)
                or session.tenant != scope.tenant
                or session.reviewer != context_grant.reviewer
                or not _valid_window(session.issued_at, session.expires_at, now)
                or self._revoked(db, session.session_id)
            ):
                return Result("DENY", "REVIEWER_SESSION_INVALID")
            if review_context_archive is None:
                return self._unknown("REVIEW_CONTEXT_ARCHIVE_MISSING")
            try:
                package = inspect_zip(
                    review_context_archive, expected_sha256=context_grant.archive_sha256,
                )
            except ContextPackageError:
                return Result("DENY", "REVIEW_CONTEXT_ARCHIVE_INVALID")
            document = next(
                (item for item in package.documents if item.path == context_grant.document_path),
                None,
            )
            if document is None:
                return Result("DENY", "REVIEW_CONTEXT_DOCUMENT_MISSING")
            review_context = ReviewContext(
                context_grant.grant_id, package.sha256, document.path, document.sha256,
                context_grant.reviewer,
            )

        disclosure = self._disclosure
        if type(disclosure) is not OrderStatusDisclosure or not is_sha256_reference(disclosure.policy_hash):
            return Result("DENY", "DISCLOSURE_AUTHORITY_REQUIRED")
        fact_binding = render_binding(
            request, observation, sender=self.sender, source_grant_id=grant.grant_id,
            policy_hash=disclosure.policy_hash,
        )
        try:
            with disclosure.hold_render(fact_binding, scope, self.clock) as (admitted_at, event_hash):
                if not self._render_current(observation, admitted_at):
                    return Result("DENY", "ORDER_DISCLOSURE_STALE")
                draft = MailDraft(
                    scope.mailbox, request.message_id, request.message_version, self.sender,
                    (scope.recipient,), (), (), "Order status",
                    f"Order {scope.order}: {observation.status.value}.\n".encode(),
                )
                bound = bind_mail_draft(
                    draft, action_id=request.action_id, actor=scope.requester, agent=scope.agent,
                    tenant=scope.tenant, policy_version=scope.policy,
                )
                binding = sha256_payload({
                    "purpose": "offline_order_status_simulation",
                    "mail_review_binding": bound.binding,
                    "render_binding": fact_binding,
                    "render_approval_event": event_hash,
                    "source_provenance": provenance,
                    **({"review_context": {
                        **review_context.evidence(), "reviewer": review_context.reviewer,
                    }} if review_context else {}),
                })
                if not self._render_current(observation, self.clock()):
                    return Result("DENY", "ORDER_DISCLOSURE_STALE")
        except (AuthorityRegistryError, ValueError, OSError):
            return Result("DENY", "DISCLOSURE_AUTHORITY_REQUIRED")
        return Result(
            "PREPARED", "ORDER_STATUS_BOUND",
            PreparedMail(scope, draft, binding, observation, grant.grant_id, event_hash, provenance, review_context),
            review_document=document if session is not None else None,
        )

    def _render_current(self, observation: OrderObservation, now: datetime) -> bool:
        grant = self.source_grant
        return (
            _datetime_snapshot(now) is not None
            and _valid_window(grant.issued_at, grant.expires_at, now)
            and timedelta(0) <= now - observation.observed_at <= self.max_age
        )

    def prepare(
        self, request: Request, observations: tuple[OrderObservation, ...],
        *, review_context_archive: bytes | None = None,
    ) -> Result:
        """Prepare an internal candidate from the trusted harness's current observations."""
        try:
            with closing(self._connect()) as db:
                # Match the dispatch lock order and pin local source revocation
                # state through assembly of the governed draft.
                db.execute("BEGIN IMMEDIATE")
                return self._prepare(request, observations, self.clock(), db, review_context_archive)
        except sqlite3.Error:
            return Result("DENY", "SIMULATION_STATE_UNAVAILABLE")

    def release_preview(
        self, request: Request, observations: tuple[OrderObservation, ...],
        candidate: PreparedMail, *, reviewer: str, credential: bytes,
        review_context_archive: bytes | None = None,
    ) -> PreviewRelease:
        """Release one exact HTML draft to its authenticated local reviewer."""
        from gateway.offline_mail_reviewer import OfflineReviewerIdentity
        from gateway.request_identity import RequestIdentityError
        from gateway.request_identity_replay_store import RequestIdentityReplayStoreError
        from security.request_signing import RequestSignatureError

        identity = self._review_identity
        disclosure = self._disclosure
        snapshot = _prepared_snapshot(candidate)
        if (type(identity) is not OfflineReviewerIdentity or type(reviewer) is not str
                or not _identifier(reviewer) or type(credential) is not bytes):
            return PreviewRelease("DENY", "PREVIEW_REVIEWER_INVALID")
        if snapshot is None or type(disclosure) is not OrderStatusDisclosure:
            return PreviewRelease("DENY", "PREVIEW_CANDIDATE_INVALID")
        try:
            with closing(self._connect()) as db:
                db.execute("PRAGMA synchronous = FULL")
                db.execute("BEGIN IMMEDIATE")
                current = self._prepare(request, observations, self.clock(), db, review_context_archive)
                prepared = current.prepared
                if prepared is None or _prepared_snapshot(prepared) != snapshot:
                    return PreviewRelease("DENY", "PREVIEW_CANDIDATE_CHANGED")
                scope = prepared.scope
                if (reviewer in (scope.requester, scope.agent)
                        or (prepared.review_context is not None and reviewer != prepared.review_context.reviewer)):
                    return PreviewRelease("DENY", "PREVIEW_REVIEWER_INVALID")
                html = current._render_review_html(prepared).encode("utf-8")
                binding = preview_binding(prepared, reviewer, html, disclosure.policy_hash)
                facts = render_binding(
                    request, prepared.observation, sender=self.sender,
                    source_grant_id=prepared.source_grant_id, policy_hash=disclosure.policy_hash,
                )
                with (
                    self._hold_source(prepared.observation) as source_provenance,
                    disclosure.hold_render(facts, scope, self.clock) as (_, render_event),
                    disclosure.hold_approval(binding, scope, reviewer, PREVIEW_PURPOSE, self.clock)
                    as (_, approval_event),
                ):
                    if (render_event != prepared.render_approval_event
                            or source_provenance != prepared.source_provenance):
                        return PreviewRelease("DENY", "PREVIEW_CANDIDATE_CHANGED")
                    session = identity.authenticate_preview(credential, binding, self.clock())
                    if (session is None or session.tenant != scope.tenant or session.reviewer != reviewer
                            or session.release_guard is None):
                        return PreviewRelease("DENY", "PREVIEW_REVIEWER_INVALID")
                    with session.release_guard(self.clock) as admitted_at:
                        if not self._review_release_current(db, prepared, session, admitted_at):
                            return PreviewRelease("DENY", "PREVIEW_AUTHORITY_CHANGED")
                        release_key = sha256_reference([
                            DISCLOSURE_SCHEMA, PREVIEW_PURPOSE, scope.tenant,
                            request.action_id, reviewer, hashlib.sha256(html).hexdigest(),
                        ])
                        row = (
                            binding, approval_event, sha256_payload(session.session_id),
                            admitted_at.isoformat(),
                        )
                        inserted = db.execute(
                            """INSERT INTO preview_releases (
                                   release_key, preview_binding, approval_event, session_hash, admitted_at
                               ) VALUES (?, ?, ?, ?, ?) ON CONFLICT(release_key) DO NOTHING""",
                            (release_key, *row),
                        )
                        if inserted.rowcount != 1:
                            saved = db.execute(
                                "SELECT 1 FROM preview_releases WHERE release_key = ?", (release_key,),
                            ).fetchone()
                            reason = "PREVIEW_ALREADY_ADMITTED" if saved else "PREVIEW_AUDIT_UNAVAILABLE"
                            return PreviewRelease("DENY", reason)
                        db.commit()
                        # Re-pin local revocations after the audit commit. Keep
                        # all guards through the final checks and local handoff.
                        db.execute("BEGIN IMMEDIATE")
                        saved = db.execute(
                            """SELECT preview_binding, approval_event, session_hash, admitted_at
                               FROM preview_releases WHERE release_key = ?""", (release_key,),
                        ).fetchone()
                        if saved != row:
                            return PreviewRelease("DENY", "PREVIEW_AUDIT_UNAVAILABLE")
                        if not self._review_release_current(db, prepared, session, self.clock()):
                            return PreviewRelease("DENY", "PREVIEW_AUTHORITY_CHANGED")
                        released = PreviewRelease("RELEASED", "PREVIEW_ADMITTED", html)
                return released
        except sqlite3.Error:
            return PreviewRelease("DENY", "PREVIEW_AUDIT_UNAVAILABLE")
        except OrderSourceEvidenceError:
            return PreviewRelease("DENY", "PREVIEW_AUTHORITY_CHANGED")
        except (RequestIdentityError, RequestIdentityReplayStoreError, RequestSignatureError):
            return PreviewRelease("DENY", "PREVIEW_REVIEWER_INVALID")
        except (AuthorityRegistryError, ReviewerAuthorityChanged, ValueError, OSError):
            return PreviewRelease("DENY", "PREVIEW_AUTHORITY_CHANGED")

    def _review_release_current(
        self, db: sqlite3.Connection, prepared: PreparedMail, session: ReviewerSession, now: datetime,
    ) -> bool:
        if (not self._render_current(prepared.observation, now)
                or not _valid_window(session.issued_at, session.expires_at, now)
                or self._revoked(db, prepared.source_grant_id) or self._revoked(db, session.session_id)):
            return False
        context = self.review_context_grant
        return context is None or (
            _valid_window(context.issued_at, context.expires_at, now)
            and not self._revoked(db, context.grant_id)
        )

    def read_review_document(
        self, request: Request, observations: tuple[OrderObservation, ...],
        candidate: PreparedMail, *, review_context_archive: bytes, credential: bytes,
    ) -> DocumentRelease:
        """Release only the selected context document to its signed reviewer."""
        from gateway.offline_mail_reviewer import OfflineReviewerIdentity
        from gateway.request_identity import RequestIdentityError
        from gateway.request_identity_replay_store import RequestIdentityReplayStoreError
        from security.request_signing import RequestSignatureError

        candidate_snapshot = _prepared_snapshot(candidate)
        if candidate_snapshot is None:
            return DocumentRelease("DENY", "REVIEWED_ACTION_CHANGED")
        candidate_binding, *_ = candidate_snapshot
        identity = self._review_identity
        disclosure = self._disclosure
        if type(identity) is not OfflineReviewerIdentity or type(credential) is not bytes:
            return DocumentRelease("DENY", "REVIEWER_SESSION_UNAVAILABLE")
        if type(disclosure) is not OrderStatusDisclosure:
            return DocumentRelease("DENY", "DISCLOSURE_AUTHORITY_REQUIRED")
        try:
            session = identity.authenticate_document(credential, candidate_binding, self.clock())
            if session is None or session.release_guard is None:
                return DocumentRelease("DENY", "REVIEWER_SESSION_UNAVAILABLE")
            with closing(self._connect()) as db:
                db.execute("PRAGMA synchronous = FULL")
                db.execute("BEGIN IMMEDIATE")
                now = self.clock()
                current = self._prepare(
                    request, observations, now, db, review_context_archive,
                    session=session,
                )
                prepared = current.prepared
                if prepared is None:
                    return DocumentRelease(current.decision, current.reason)
                if _prepared_snapshot(prepared) != candidate_snapshot:
                    return DocumentRelease("DENY", "REVIEWED_ACTION_CHANGED")
                context = prepared.review_context
                document = current.review_document
                if context is None or document is None:
                    return DocumentRelease("DENY", "REVIEW_DOCUMENT_UNAVAILABLE")
                facts = render_binding(
                    request, prepared.observation, sender=self.sender,
                    source_grant_id=prepared.source_grant_id, policy_hash=disclosure.policy_hash,
                )
                with (
                    self._hold_source(prepared.observation) as source_provenance,
                    disclosure.hold_render(facts, prepared.scope, self.clock) as (_, render_event),
                    session.release_guard(self.clock) as admitted_at,
                ):
                    if (render_event != prepared.render_approval_event
                            or source_provenance != prepared.source_provenance
                            or not self._review_release_current(db, prepared, session, admitted_at)):
                        return DocumentRelease("DENY", "REVIEWER_AUTHORITY_CHANGED")
                    release_id = self._record_review_release(db, prepared, context, session, admitted_at)
                    db.commit()
                    db.execute("BEGIN IMMEDIATE")
                    audit = db.execute(
                        """SELECT action_binding, session_hash, document_sha256
                           FROM review_document_releases WHERE id = ?""", (release_id,),
                    ).fetchone()
                    if audit != (prepared.binding, sha256_payload([session.tenant, session.session_id]), document.sha256):
                        return DocumentRelease("DENY", "REVIEW_RELEASE_AUDIT_UNAVAILABLE")
                    if not self._review_release_current(db, prepared, session, self.clock()):
                        return DocumentRelease("DENY", "REVIEWER_AUTHORITY_CHANGED")
                return DocumentRelease("RELEASED", "REVIEW_DOCUMENT_ADMITTED", document, release_id)
        except (RequestIdentityError, RequestIdentityReplayStoreError, RequestSignatureError):
            return DocumentRelease("DENY", "REVIEWER_SESSION_UNAVAILABLE")
        except (AuthorityRegistryError, OrderSourceEvidenceError, ReviewerAuthorityChanged, ValueError, OSError):
            return DocumentRelease("DENY", "REVIEWER_AUTHORITY_CHANGED")
        except sqlite3.Error:
            return DocumentRelease("DENY", "REVIEW_RELEASE_AUDIT_UNAVAILABLE")

    @staticmethod
    def _record_review_release(
        db: sqlite3.Connection, prepared: PreparedMail, context: ReviewContext,
        session: ReviewerSession, now: datetime,
    ) -> int:
        # Older simulator databases acquire this table in the same transaction
        # as their first authorized release. Standalone preparation stays read-only.
        db.execute("""
            CREATE TABLE IF NOT EXISTS review_document_releases (
                id INTEGER PRIMARY KEY,
                action_binding TEXT NOT NULL,
                tenant_hash TEXT NOT NULL,
                reviewer_hash TEXT NOT NULL,
                session_hash TEXT NOT NULL,
                context_grant_hash TEXT NOT NULL,
                archive_sha256 TEXT NOT NULL,
                document_sha256 TEXT NOT NULL,
                authorized_at TEXT NOT NULL
            )
        """)
        cursor = db.execute(
            """INSERT INTO review_document_releases (
                action_binding, tenant_hash, reviewer_hash, session_hash, context_grant_hash,
                archive_sha256, document_sha256, authorized_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                prepared.binding, sha256_payload(session.tenant),
                sha256_payload([session.tenant, session.reviewer]),
                sha256_payload([session.tenant, session.session_id]), sha256_payload(context.grant_id),
                context.archive_sha256, context.document_sha256, now.isoformat(),
            ),
        )
        if cursor.rowcount != 1 or cursor.lastrowid is None:
            raise sqlite3.IntegrityError("REVIEW_RELEASE_AUDIT_NOT_RECORDED")
        return cursor.lastrowid

    @staticmethod
    def _revoked(db: sqlite3.Connection, grant_id: str) -> bool:
        return db.execute(
            "SELECT 1 FROM simulation_revocations WHERE grant_hash = ?", (sha256_payload(grant_id),),
        ).fetchone() is not None

    def dispatch(
        self, request: Request, observations: tuple[OrderObservation, ...], candidate: PreparedMail,
        *, review: DryRunGrant | None, grant: SimulationGrant | None,
        outcome: Simulation,
        review_context_archive: bytes | None = None,
    ) -> Result:
        """Simulate an attempt using separate trusted review and execution fixtures."""
        if not isinstance(outcome, Simulation):
            return Result("DENY", "SIMULATION_OUTCOME_INVALID")
        try:
            with closing(self._connect()) as db, ExitStack() as source_guard, db:
                db.execute("BEGIN IMMEDIATE")
                now = self.clock()
                if db.execute("SELECT stopped FROM simulation_control WHERE id = 1").fetchone() != (0,):
                    return Result("DENY", "SIMULATION_STOPPED")
                current = self._prepare(request, observations, now, db, review_context_archive)
                if current.prepared is None:
                    return current
                candidate_snapshot = _prepared_snapshot(candidate)
                prepared_snapshot = _prepared_snapshot(current.prepared)
                if (candidate_snapshot is None or prepared_snapshot is None
                        or candidate_snapshot != prepared_snapshot):
                    return Result("DENY", "REVIEWED_ACTION_CHANGED")
                canonical = current.prepared
                if (review is None or review.revoked is not False
                        or review.request_binding != canonical.binding or not _identifier(review.reviewer)
                        or review.reviewer in (request.scope.requester, request.scope.agent)
                        or (canonical.review_context is not None
                            and review.reviewer != canonical.review_context.reviewer)
                        or not _valid_window(review.issued_at, review.expires_at, now)):
                    return Result("DENY", "REVIEW_MISSING_OR_INVALID")
                if (grant is None or not _identifier(grant.grant_id)
                        or grant.grant_id == self.source_grant.grant_id
                        or (canonical.review_context is not None
                            and grant.grant_id == canonical.review_context.grant_id)
                        or grant.binding != canonical.binding
                        or not _valid_window(grant.issued_at, grant.expires_at, now)
                        or self._revoked(db, grant.grant_id)):
                    return Result("DENY", "SIMULATION_GRANT_INVALID")
                if source_guard.enter_context(self._hold_source(canonical.observation)) != canonical.source_provenance:
                    return Result("DENY", "SOURCE_OBSERVATION_UNVERIFIED")
                attempt = sha256_payload([request.scope.tenant, request.action_id])
                saved = db.execute(
                    """INSERT INTO simulated_order_mail (
                           attempt_hash, action_binding, source_hash, source_grant_hash,
                           dispatch_grant_hash, policy_hash, attempted_at, accepted_at, confirmed_at, outcome
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(attempt_hash) DO NOTHING""",
                    (attempt, canonical.binding, sha256_payload([
                        canonical.scope.source, canonical.observation.version,
                        canonical.observation.observed_at.isoformat(), canonical.source_provenance,
                    ]), sha256_payload(canonical.source_grant_id), sha256_payload(grant.grant_id),
                     sha256_payload(canonical.scope.policy), now.isoformat(),
                     None if outcome is Simulation.TIMEOUT else now.isoformat(),
                     now.isoformat() if outcome is Simulation.CONFIRMED else None, outcome.value),
                )
                if saved.rowcount != 1:
                    previous = db.execute(
                        "SELECT outcome FROM simulated_order_mail WHERE attempt_hash = ? AND action_binding = ?",
                        (attempt, canonical.binding),
                    ).fetchone()
                    return Result(
                        "DENY", "ACTION_ALREADY_ATTEMPTED",
                        previous_outcome=Simulation(previous[0]) if previous is not None else None,
                    )
            return Result(
                "SIMULATED", outcome.value, prepared=canonical, attempted=True,
                accepted="UNKNOWN" if outcome is Simulation.TIMEOUT else "CONFIRMED",
                confirmed="CONFIRMED" if outcome is Simulation.CONFIRMED else "UNKNOWN",
            )
        except OrderSourceEvidenceError:
            return Result("DENY", "SOURCE_OBSERVATION_UNVERIFIED")
        except (sqlite3.Error, ValueError):
            return Result("DENY", "SIMULATION_AUDIT_UNAVAILABLE")
