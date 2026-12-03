"""Synthetic order-status workflow with an offline-only dispatch simulator.

Requests carry no grants. The trusted local harness supplies observations,
clock and independently provisioned review and simulation grant fixtures.
No mailbox, provider or delivery adapter exists.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
import re
import sqlite3
from typing import Callable

from governance.connector_framework import sha256_payload
from governance.mail_draft_review import MailAttachment, MailDraft, bind_mail_draft
from governance.product_dry_run import DryRunGrant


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
        }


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
    return (scope, draft, prepared.binding, observation, prepared.source_grant_id)


class OfflineOrderStatusMail:
    def __init__(
        self, database: Path, *, source_grant: SourceGrant, sender: str,
        max_age: timedelta, escalation_enabled: bool = False,
        clock: Callable[[], datetime] = _utc_now,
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
        })
        return Result("PREPARED", "ORDER_STATUS_BOUND", PreparedMail(scope, draft, binding, observation, grant.grant_id))

    def prepare(
        self, request: Request, observations: tuple[OrderObservation, ...],
    ) -> Result:
        """Read the operator-provisioned synthetic observation snapshot."""
        try:
            with closing(self._connect()) as db:
                return self._prepare(request, observations, self.clock(), db)
        except sqlite3.Error:
            return Result("DENY", "SIMULATION_STATE_UNAVAILABLE")

    @staticmethod
    def _revoked(db: sqlite3.Connection, grant_id: str) -> bool:
        return db.execute(
            "SELECT 1 FROM simulation_revocations WHERE grant_hash = ?", (sha256_payload(grant_id),),
        ).fetchone() is not None

    def dispatch(
        self, request: Request, observations: tuple[OrderObservation, ...], candidate: PreparedMail,
        *, review: DryRunGrant | None, grant: SimulationGrant | None,
        outcome: Simulation,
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
                current = self._prepare(request, observations, now, db)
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
                        or not _valid_window(review.issued_at, review.expires_at, now)):
                    return Result("DENY", "REVIEW_MISSING_OR_INVALID")
                if (grant is None or not _identifier(grant.grant_id)
                        or grant.grant_id == self.source_grant.grant_id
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
