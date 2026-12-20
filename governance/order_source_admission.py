"""Verify synthetic order observations against the current enrolled source record."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Iterator

from gateway.request_identity import (
    RequestIdentityError,
    authenticate_gateway_request,
    revalidate_gateway_request_identity,
)
from governance.durable_authority_registries import (
    IDENTITY,
    AuthorityRegistryError,
    DurableAuthorityRegistry,
)
from governance.hashing import sha256_reference

if TYPE_CHECKING:
    from governance.offline_order_status_mail import OrderObservation


SOURCE_SCHEMA = "usbay.offline_order_observation.v1"
SOURCE_AUDIENCE = "usbay.governed_mail"
SOURCE_PURPOSE = "offline_synthetic_order_observation"
SOURCE_ENVIRONMENT = "offline_synthetic_order_source"
SOURCE_METHOD = "POST"
SOURCE_PATH = "/offline/governed-mail/order-observation"


class OrderSourceEvidenceError(RuntimeError):
    """Source evidence is absent, invalid or no longer current."""


def observation_payload(observation: OrderObservation) -> dict:
    """Exact source credential body, also used to bind the current observation."""
    scope = observation.scope
    return {
        "schema": SOURCE_SCHEMA,
        "tenant_id": scope.tenant,
        "actor_id": scope.source,
        "scope": asdict(scope),
        "version": observation.version,
        "observed_at": observation.observed_at.isoformat(),
        "status": observation.status.value,
        "classification": observation.classification,
        "buyer": observation.buyer,
        "supplier": observation.supplier,
    }


@dataclass(frozen=True)
class OrderSourceAdmission:
    """Trusted configuration for one publisher and independently maintained current record."""

    identity_reference: str
    key_config: Path
    registry_path: Path
    evidence_path: Path | None = None

    @contextmanager
    def hold_current(
        self, observation: OrderObservation, clock: Callable[[], datetime], *, max_age: timedelta,
    ) -> Iterator[str]:
        if type(observation.source_credential) is not bytes:
            raise OrderSourceEvidenceError
        with ExitStack() as lock:
            try:
                registry = DurableAuthorityRegistry(self.registry_path, evidence_path=self.evidence_path)
                verification = {
                    "credential_json": observation.source_credential,
                    "request_body_json": observation_payload(observation),
                    "method": SOURCE_METHOD,
                    "path": SOURCE_PATH,
                    "request_key_config_path": self.key_config,
                    "authority_registry": registry,
                }
                identity = authenticate_gateway_request(
                    **verification, expected_audience=SOURCE_AUDIENCE, expected_purpose=SOURCE_PURPOSE,
                    expected_environment=SOURCE_ENVIRONMENT, now=clock(),
                )
                if identity.identity_reference != self.identity_reference:
                    raise OrderSourceEvidenceError
                valid_from = datetime.fromisoformat(identity.valid_from)
                valid_until = datetime.fromisoformat(identity.valid_until)

                def revalidate(now: datetime) -> None:
                    if (not valid_from <= now < valid_until
                            or not timedelta(0) <= now - observation.observed_at <= max_age):
                        raise OrderSourceEvidenceError
                    revalidate_gateway_request_identity(identity, **verification, now=now)

                admitted_at = lock.enter_context(registry.hold_current_event(
                    IDENTITY, self.identity_reference, expected_event_hash=identity.identity_event_hash, clock=clock,
                ))
                revalidate(admitted_at)
                record = next((
                    item for item in registry.current_authority_records(IDENTITY)
                    if item["authority_reference"] == self.identity_reference
                    and item["record_hash"] == identity.identity_record_hash
                ), None)
                if (record is None or not record.get("expires_at")
                        or record.get("order_observation_binding") != identity.request_body_hash):
                    raise OrderSourceEvidenceError
            except (RequestIdentityError, AuthorityRegistryError, ValueError, OSError) as exc:
                raise OrderSourceEvidenceError from exc

            # Exceptions raised by the caller under the pin retain their own
            # meaning, including reviewer authentication and audit failures.
            yield sha256_reference([SOURCE_SCHEMA, identity.identity_event_hash, identity.authenticated_request_digest])
            try:
                revalidate(clock())
            except (RequestIdentityError, AuthorityRegistryError, ValueError, OSError) as exc:
                raise OrderSourceEvidenceError from exc
