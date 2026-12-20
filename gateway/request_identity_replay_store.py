from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from gateway.request_identity import VerifiedRequestIdentity, is_authenticated_request_identity
from governance.hashing import is_sha256_reference, sha256_reference


RESERVED = "RESERVED"
REPLAY = "REPLAY"
CONFLICT = "CONFLICT"

_REPLAY_SCHEMA = """CREATE TABLE request_identity_replay (
    caller_scope TEXT NOT NULL,
    scope TEXT NOT NULL CHECK (scope IN ('nonce', 'request_id')),
    value_hash TEXT NOT NULL,
    authenticated_request_digest TEXT NOT NULL,
    reserved_at TEXT NOT NULL,
    PRIMARY KEY (caller_scope, scope, value_hash)
)"""
_METADATA_SCHEMA = """CREATE TABLE request_identity_replay_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    store_id TEXT NOT NULL,
    state_hash TEXT NOT NULL
)"""
_PROVISIONED_SCHEMA = {
    ("table", "request_identity_replay", _REPLAY_SCHEMA),
    ("table", "request_identity_replay_metadata", _METADATA_SCHEMA),
}
# The full-state integrity check is deliberately bounded for the local fixture.
_MAX_PROVISIONED_ROWS = 8192
_INVALID_STATE = "REQUEST_IDENTITY_REPLAY_STORE_INVALID"
_ReservationRow = tuple[str, str, str, str, str]


class RequestIdentityReplayStoreError(RuntimeError):
    def __init__(self, code: str = "REQUEST_IDENTITY_REPLAY_STORE_UNAVAILABLE") -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ReplayReservation:
    status: str
    reason_code: str


class RequestIdentityReplayStore:
    """Durable, process-safe replay reservations for authenticated HTTP callers."""

    def __init__(
        self, path: str | Path, *, timeout_seconds: float = 0.0,
        expected_store_id: str | None = None,
    ) -> None:
        if expected_store_id is not None and not is_sha256_reference(expected_store_id):
            raise RequestIdentityReplayStoreError(_INVALID_STATE)
        self.path = Path(path)
        self.timeout_seconds = timeout_seconds
        self._expected_store_id = expected_store_id

    @staticmethod
    def provision(path: str | Path) -> str:
        """Create a fresh local store for a trusted provisioner to pin in configuration."""
        target = Path(path)
        store_id = sha256_reference(["usbay.request_identity_replay_store.v1", secrets.token_hex(32)])
        try:
            # Exclusive creation rejects both existing state and dangling symlinks.
            os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            with closing(sqlite3.connect(target.absolute().as_uri() + "?mode=rw", uri=True)) as db:
                db.execute("PRAGMA synchronous=EXTRA")
                db.execute("BEGIN IMMEDIATE")
                db.execute(_REPLAY_SCHEMA)
                db.execute(_METADATA_SCHEMA)
                db.execute(
                    "INSERT INTO request_identity_replay_metadata VALUES (1, ?, ?)",
                    (store_id, _state_hash(store_id, [])),
                )
                db.commit()
        except (sqlite3.Error, OSError) as exc:
            raise RequestIdentityReplayStoreError() from exc
        return store_id

    def reserve(
        self,
        authenticated_identity: object,
        *,
        reserved_at: str,
    ) -> ReplayReservation:
        if not is_authenticated_request_identity(authenticated_identity):
            raise RequestIdentityReplayStoreError("REQUEST_IDENTITY_REPLAY_CONTEXT_UNVERIFIED")
        context = cast(VerifiedRequestIdentity, authenticated_identity)
        if not isinstance(reserved_at, str) or not reserved_at:
            raise RequestIdentityReplayStoreError("REQUEST_IDENTITY_REPLAY_INPUT_INVALID")
        if not all(
            is_sha256_reference(value)
            for value in (
                context.caller_scope,
                context.nonce_hash,
                context.authenticated_request_digest,
            )
        ) or not context.request_id:
            raise RequestIdentityReplayStoreError("REQUEST_IDENTITY_REPLAY_INPUT_INVALID")

        caller_scope = context.caller_scope
        authenticated_request_digest = context.authenticated_request_digest
        nonce_hash = _scoped_value_hash(caller_scope, "nonce", context.nonce_hash)
        request_id_hash = _scoped_value_hash(caller_scope, "request_id", context.request_id)
        try:
            with self._transaction() as (connection, prior_rows):
                if prior_rows is None:
                    existing = dict(connection.execute(
                        """
                        SELECT scope, authenticated_request_digest
                        FROM request_identity_replay
                        WHERE caller_scope = ?
                          AND ((scope = 'nonce' AND value_hash = ?)
                            OR (scope = 'request_id' AND value_hash = ?))
                        """,
                        (caller_scope, nonce_hash, request_id_hash),
                    ))
                else:
                    expected_keys = {("nonce", nonce_hash), ("request_id", request_id_hash)}
                    existing = {
                        scope: digest for caller, scope, value, digest, _ in prior_rows
                        if caller == caller_scope and (scope, value) in expected_keys
                    }
                if existing:
                    connection.rollback()
                    if len(existing) == 2 and all(
                        digest == authenticated_request_digest for digest in existing.values()
                    ):
                        return ReplayReservation(REPLAY, "REQUEST_IDENTITY_REPLAY")
                    return ReplayReservation(CONFLICT, "REQUEST_IDENTITY_REUSE_CONFLICT")
                rows = (
                    (caller_scope, "nonce", nonce_hash, authenticated_request_digest, reserved_at),
                    (caller_scope, "request_id", request_id_hash, authenticated_request_digest, reserved_at),
                )
                if prior_rows is not None and len(prior_rows) + len(rows) > _MAX_PROVISIONED_ROWS:
                    raise RequestIdentityReplayStoreError("REQUEST_IDENTITY_REPLAY_STORE_CAPACITY")
                self._insert_reservations(connection, rows)
                if prior_rows is not None:
                    self._seal_reservation(connection, prior_rows, rows)
                connection.commit()
                return ReplayReservation(RESERVED, "REQUEST_IDENTITY_REPLAY_RESERVED")
        except (sqlite3.Error, OSError) as exc:
            raise RequestIdentityReplayStoreError() from exc

    @contextmanager
    def _transaction(self):
        store_id = self._expected_store_id
        if store_id is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            location = self.path
        else:
            location = self.path.absolute().as_uri() + "?mode=rw"
        with closing(sqlite3.connect(
            location, timeout=self.timeout_seconds, isolation_level=None, uri=store_id is not None,
        )) as connection:
            if store_id is None:
                self._configure_connection(connection)
            connection.execute("PRAGMA synchronous=FULL")
            if store_id is None:
                connection.execute(_REPLAY_SCHEMA.replace("CREATE TABLE", "CREATE TABLE IF NOT EXISTS", 1))
            connection.execute("BEGIN IMMEDIATE")
            prior_rows = self._read_provisioned_state(connection, store_id) if store_id is not None else None
            yield connection, prior_rows

    @staticmethod
    def _read_provisioned_state(connection: sqlite3.Connection, store_id: str) -> list[_ReservationRow]:
        schema = set(connection.execute(
            "SELECT type, name, sql FROM sqlite_schema WHERE substr(name, 1, 7) != 'sqlite_'",
        ))
        if schema != _PROVISIONED_SCHEMA or connection.execute("PRAGMA journal_mode").fetchone() != ("delete",):
            raise RequestIdentityReplayStoreError(_INVALID_STATE)
        rows = _ordered_rows(connection)
        metadata = connection.execute(
            "SELECT singleton, store_id, state_hash FROM request_identity_replay_metadata LIMIT 2",
        ).fetchall()
        if metadata != [(1, store_id, _state_hash(store_id, rows))]:
            raise RequestIdentityReplayStoreError(_INVALID_STATE)
        return rows

    def _seal_reservation(
        self, connection: sqlite3.Connection, prior_rows: list[_ReservationRow],
        inserted: tuple[_ReservationRow, _ReservationRow],
    ) -> None:
        store_id = self._expected_store_id
        if store_id is None:
            raise RequestIdentityReplayStoreError(_INVALID_STATE)
        actual = _ordered_rows(connection)
        if actual != sorted([*prior_rows, *inserted]):
            raise RequestIdentityReplayStoreError(_INVALID_STATE)
        state_hash = _state_hash(store_id, actual)
        updated = connection.execute(
            "UPDATE request_identity_replay_metadata SET state_hash = ? WHERE singleton = 1 AND store_id = ?",
            (state_hash, store_id),
        )
        if updated.rowcount != 1:
            raise RequestIdentityReplayStoreError(_INVALID_STATE)

    def _configure_connection(self, connection: sqlite3.Connection) -> None:
        timeout_ms = max(0, int(self.timeout_seconds * 1000))
        connection.execute(f"PRAGMA busy_timeout={timeout_ms}")
        deadline = time.monotonic() + self.timeout_seconds
        while True:
            try:
                connection.execute("PRAGMA journal_mode=WAL")
                return
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or time.monotonic() >= deadline:
                    raise
                time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))

    def _insert_reservations(
        self,
        connection: sqlite3.Connection,
        rows: tuple[tuple[str, str, str, str, str], tuple[str, str, str, str, str]],
    ) -> None:
        statement = """
            INSERT INTO request_identity_replay
                (caller_scope, scope, value_hash, authenticated_request_digest, reserved_at)
            VALUES (?, ?, ?, ?, ?)
        """
        connection.execute(statement, rows[0])
        self._after_first_insert(connection)
        connection.execute(statement, rows[1])

    def _after_first_insert(self, _connection: sqlite3.Connection) -> None:
        """Test seam for proving transaction rollback; production is a no-op."""


def _scoped_value_hash(caller_scope: str, scope: str, value: str) -> str:
    material = f"usbay.gateway.request_identity.replay.v1\x00{caller_scope}\x00{scope}\x00{value}"
    return "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def _ordered_rows(connection: sqlite3.Connection) -> list[_ReservationRow]:
    # Scan canonical table rows. The primary-key index isn't the integrity witness.
    rows = connection.execute(
        """SELECT caller_scope, scope, value_hash, authenticated_request_digest, reserved_at
           FROM request_identity_replay NOT INDEXED
           ORDER BY caller_scope, scope, value_hash LIMIT ?""",
        (_MAX_PROVISIONED_ROWS + 1,),
    ).fetchall()
    if len(rows) > _MAX_PROVISIONED_ROWS or any(type(value) is not str for row in rows for value in row):
        raise RequestIdentityReplayStoreError(_INVALID_STATE)
    return rows


def _state_hash(store_id: str, rows: list[_ReservationRow]) -> str:
    return sha256_reference(["usbay.request_identity_replay_state.v1", store_id, rows])


__all__ = [
    "CONFLICT",
    "REPLAY",
    "RESERVED",
    "ReplayReservation",
    "RequestIdentityReplayStore",
    "RequestIdentityReplayStoreError",
]
