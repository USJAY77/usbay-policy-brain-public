"""Synthetic order-status workflow with an offline-only dispatch simulator.

Requests carry no grants. The trusted local harness supplies observations,
clock and independently provisioned grant fixtures. Optional package text is
for review in that harness, and has no role in drafting or dispatch authority.
No mailbox, provider or delivery adapter exists.
"""
from __future__ import annotations

from contextlib import AbstractContextManager, closing, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
from html import escape
from pathlib import Path
import re
import sqlite3
from typing import Callable

from governance.connector_framework import sha256_payload
from governance.context_package import ContextDocument, ContextPackageError, inspect_zip
from governance.mail_draft_review import MailAttachment, MailDraft, bind_mail_draft
from governance.product_dry_run import DryRunGrant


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


@dataclass(frozen=True)
class SourceGrant:
    grant_id: str
    scope: Scope
    issued_at: datetime
    expires_at: datetime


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
    scope: Scope
    draft: MailDraft = field(repr=False)
    binding: str
    observation: OrderObservation
    source_grant_id: str
    review_context: ReviewContext | None = None

    def review_card(self) -> dict:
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
    review_release_id: int | None = None

    def review_card(self) -> dict:
        return {
            **(self.prepared.review_card() if self.prepared is not None else {}),
            "decision": self.decision,
            "reason": self.reason,
            "attempted": self.attempted,
            "accepted": self.accepted,
            "confirmed": self.confirmed,
            "previous_outcome": self.previous_outcome.value if self.previous_outcome else None,
            "next_action": self._next_action(),
            **({"review_release_id": self.review_release_id} if self.review_release_id is not None else {}),
        }

    def render_review_html(self) -> str:
        """Render a read-only document for the trusted offline review harness."""
        card = self.review_card()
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
        if self.prepared is not None:
            draft = (
                "<h2>Draft</h2><dl>"
                f"<dt>To</dt><dd>{escape(card['recipient'])}</dd>"
                f"<dt>Subject</dt><dd>{escape(self.prepared.draft.subject)}</dd></dl>"
                f"<pre>{escape(self.prepared.draft.body.decode('utf-8', errors='replace'))}</pre>"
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
    return (scope, observation.version, observed, observation.status.value)


def _prepared_snapshot(prepared: object) -> tuple | None:
    """Return plain values only after every nested type is exact."""
    if type(prepared) is not PreparedMail:
        return None
    scope = _scope_snapshot(prepared.scope)
    draft = _draft_snapshot(prepared.draft)
    observation = _observation_snapshot(prepared.observation)
    if (scope is None or draft is None or observation is None or type(prepared.binding) is not str
            or type(prepared.source_grant_id) is not str):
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
    return (prepared.binding, scope, draft, observation, prepared.source_grant_id, context_snapshot)


class OfflineOrderStatusMail:
    def __init__(
        self, database: Path, *, source_grant: SourceGrant, sender: str,
        max_age: timedelta, escalation_enabled: bool = False,
        clock: Callable[[], datetime] = _utc_now,
        review_context_grant: ReviewContextGrant | None = None,
        reviewer_session: Callable[[str, datetime], ReviewerSession | None] | None = None,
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
        self._reviewer_session = reviewer_session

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
        grant = self.source_grant
        scope = request.scope
        identifiers = (
            scope.tenant, scope.requester, scope.agent, scope.mailbox, scope.order,
            scope.source, scope.policy, request.action_id, request.message_id, request.message_version,
        )
        if (scope != grant.scope or not all(map(_identifier, identifiers))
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
        fresh = [item for item in matches if now - item.observed_at <= self.max_age]
        if not fresh:
            return self._unknown("ORDER_OBSERVATION_STALE")
        if any(not isinstance(item.status, OrderStatus) or not _identifier(item.version) for item in fresh):
            return self._unknown("ORDER_OBSERVATION_INVALID")
        if len({item.status for item in fresh}) != 1:
            return self._unknown("ORDER_OBSERVATION_CONFLICT")
        observation = max(fresh, key=lambda item: (item.observed_at, item.version))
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
            "source": scope.source,
            "source_version": observation.version,
            "observed_at": observation.observed_at.isoformat(),
            "source_grant_id": grant.grant_id,
            **({"review_context": {
                **review_context.evidence(), "reviewer": review_context.reviewer,
            }} if review_context else {}),
        })
        return Result(
            "PREPARED", "ORDER_STATUS_BOUND",
            PreparedMail(scope, draft, binding, observation, grant.grant_id, review_context),
            review_document=document if session is not None else None,
        )

    def prepare(
        self, request: Request, observations: tuple[OrderObservation, ...],
        *, review_context_archive: bytes | None = None,
    ) -> Result:
        """Read the synthetic observations and any separately granted review document."""
        try:
            with closing(self._connect()) as db:
                db.execute("BEGIN")
                return self._prepare(request, observations, self.clock(), db, review_context_archive)
        except sqlite3.Error:
            return Result("DENY", "SIMULATION_STATE_UNAVAILABLE")

    def read_review_document(
        self, request: Request, observations: tuple[OrderObservation, ...],
        candidate: PreparedMail, *, review_context_archive: bytes,
    ) -> Result:
        """Commit a release admission before returning text to the reviewer."""
        candidate_snapshot = _prepared_snapshot(candidate)
        if candidate_snapshot is None:
            return Result("DENY", "REVIEWED_ACTION_CHANGED")
        candidate_binding, *_ = candidate_snapshot
        try:
            session = (
                self._reviewer_session(candidate_binding, self.clock())
                if self._reviewer_session is not None else None
            )
        except Exception:
            return Result("DENY", "REVIEWER_SESSION_UNAVAILABLE")
        if not isinstance(session, ReviewerSession):
            return Result("DENY", "REVIEWER_SESSION_UNAVAILABLE")
        try:
            with closing(self._connect()) as db:
                db.execute("PRAGMA synchronous = FULL")
                db.execute("BEGIN IMMEDIATE")
                now = self.clock()
                current = self._prepare(
                    request, observations, now, db, review_context_archive,
                    session=session,
                )
                if current.prepared is None:
                    return current
                prepared_snapshot = _prepared_snapshot(current.prepared)
                if prepared_snapshot is None or candidate_snapshot != prepared_snapshot:
                    return Result("DENY", "REVIEWED_ACTION_CHANGED")
                context = current.prepared.review_context
                if context is None or current.review_document is None:
                    return Result("DENY", "REVIEW_DOCUMENT_UNAVAILABLE")
                guard = (
                    session.release_guard(self.clock) if session.release_guard is not None
                    else nullcontext(self.clock())
                )
                with guard as admitted_at:
                    if not _valid_window(session.issued_at, session.expires_at, admitted_at):
                        return Result("DENY", "REVIEWER_SESSION_INVALID")
                    context_grant = self.review_context_grant
                    source_grant = self.source_grant
                    if (
                        context_grant is None
                        or not _valid_window(context_grant.issued_at, context_grant.expires_at, admitted_at)
                        or not _valid_window(source_grant.issued_at, source_grant.expires_at, admitted_at)
                    ):
                        return Result("DENY", "REVIEW_RELEASE_GRANT_EXPIRED")
                    release_id = self._record_review_release(
                        db, current.prepared, context, session, admitted_at,
                    )
                    db.commit()
        except ReviewerAuthorityChanged:
            return Result("DENY", "REVIEWER_AUTHORITY_CHANGED")
        except sqlite3.Error:
            return Result("DENY", "REVIEW_RELEASE_AUDIT_UNAVAILABLE")
        return replace(current, review_release_id=release_id)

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
        """Dispatch a synthetic fixture from the trusted offline harness."""
        if not isinstance(outcome, Simulation):
            return Result("DENY", "SIMULATION_OUTCOME_INVALID")
        try:
            with closing(self._connect()) as db, db:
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
                attempt = sha256_payload([request.scope.tenant, request.action_id])
                saved = db.execute(
                    """INSERT INTO simulated_order_mail (
                           attempt_hash, action_binding, source_hash, source_grant_hash,
                           dispatch_grant_hash, policy_hash, attempted_at, accepted_at, confirmed_at, outcome
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(attempt_hash) DO NOTHING""",
                    (attempt, canonical.binding, sha256_payload([
                        canonical.scope.source, canonical.observation.version,
                        canonical.observation.observed_at.isoformat(),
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
        except (sqlite3.Error, ValueError):
            return Result("DENY", "SIMULATION_AUDIT_UNAVAILABLE")
