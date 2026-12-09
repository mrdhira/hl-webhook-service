"""Sign, fan out and retry: everything between a persisted event and a target.

The receiver owns auth so the senders don't have to. Each target names its own
scheme (``hmac`` | ``bearer`` | ``none``) and the credential is read from the
environment at send time — see :meth:`app.config.Target.resolve_secret`.

Three properties this module exists to guarantee:

* **Ack fast.** :meth:`Forwarder.accept` does the durable part (insert the
  event, insert one ``pending`` delivery row per target) and returns; the route
  answers ``202`` and :meth:`Forwarder.dispatch` runs afterwards.
* **Fan out.** Targets are delivered concurrently, so a target that is timing
  out cannot delay the others.
* **Don't lose it.** Every attempt updates the delivery row, and rows left
  ``pending`` by a crash are picked up again by :meth:`drain_pending`.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

import httpx

from .config import Config, ConfigError, Target, settings
from .db import DELIVERED, FAILED, PENDING, SKIPPED, SUPPRESSED, Database, db
from .schemas import CanonicalEvent

logger = logging.getLogger("hl-webhook.forwarder")

# Status codes worth trying again: the target is up but unhappy right now.
# Everything else in 4xx is a permanent rejection (bad signature, bad path) and
# retrying it just burns the attempt budget.
RETRY_STATUS_CODES = frozenset({408, 425, 429})


def encode_body(payload: dict[str, Any]) -> bytes:
    """Deterministic JSON — the exact bytes that get signed and sent.

    Compact separators and sorted keys mean a receiver can recompute the HMAC
    over the body it received and get the same digest.
    """
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign_body(secret: str, body: bytes) -> str:
    """HMAC-SHA256 of ``body`` as lowercase hex."""
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def sign_body_v2(secret: str, body: bytes, timestamp: int) -> str:
    """Hermes v2 signature: HMAC-SHA256 of ``b"<timestamp>." + body`` as lowercase hex.

    ``timestamp`` is integer Unix seconds and must be sent unchanged in the
    timestamp header; the receiver rejects values more than 300 s off its clock.
    """
    message = str(int(timestamp)).encode("ascii") + b"." + body
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def build_headers(
    target: Target, body: bytes, *, now: Callable[[], float] = time.time
) -> dict[str, str]:
    """Headers for one request, including the target's auth.

    Raises :class:`ConfigError` when the target's secret env var is unset —
    callers treat that as a *skipped* delivery, never as a silent unsigned send.

    ``now`` is only read for ``hmac.version: v2``. It defaults to the real wall
    clock on purpose: the receiver checks the timestamp against *its* clock, and
    this runs once per attempt, so a retry 300 s later is signed afresh.
    """
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "User-Agent": "hl-webhook-services",
    }
    headers.update(target.headers)

    if target.auth == "hmac":
        secret = target.resolve_secret()
        if target.hmac_version == "v2":
            assert target.hmac_timestamp_header is not None  # set by Target for v2
            timestamp = int(now())
            headers[target.hmac_header] = sign_body_v2(secret, body, timestamp)
            headers[target.hmac_timestamp_header] = str(timestamp)
        else:
            headers[target.hmac_header] = f"{target.hmac_prefix}{sign_body(secret, body)}"
    elif target.auth == "bearer":
        headers["Authorization"] = f"Bearer {target.resolve_secret()}"
    return headers


@dataclass
class Decision:
    """What :meth:`Forwarder.accept` decided to do about one target."""

    target: Target
    status: str  # PENDING | SUPPRESSED | SKIPPED
    delivery_id: int = 0
    reason: str | None = None


@dataclass
class DeliveryResult:
    """Outcome of one target's delivery, after all retries."""

    target_id: str
    delivery_id: int
    status: str
    attempts: int = 0
    status_code: int | None = None
    error: str | None = None
    delays: list[float] = field(default_factory=list)


@dataclass
class Acceptance:
    """Result of the durable, synchronous part of ``POST /alert``."""

    event_id: int
    decisions: list[Decision]

    @property
    def queued(self) -> list[Decision]:
        return [d for d in self.decisions if d.status == PENDING]

    @property
    def suppressed(self) -> list[Decision]:
        return [d for d in self.decisions if d.status == SUPPRESSED]

    @property
    def skipped(self) -> list[Decision]:
        return [d for d in self.decisions if d.status == SKIPPED]


class Forwarder:
    """Owns the delivery side: dedup, signing, retry, fan-out.

    ``client_factory``, ``sleep``, ``clock`` and ``signing_clock`` are injected so the tests can
    run the real retry loop against a mock transport without waiting out a
    300-second backoff or a wall clock.
    """

    def __init__(
        self,
        config: Config,
        database: Database,
        *,
        client_factory: Callable[[], httpx.AsyncClient] | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        clock: Callable[[], float] = time.time,
        signing_clock: Callable[[], float] = time.time,
        max_body_bytes: int = 0,
    ) -> None:
        self.config = config
        self.db = database
        # Public on purpose: the tests swap these three to run the real retry
        # loop against a mock transport, with no wall clock and no sleeping.
        self.client_factory = client_factory or (lambda: httpx.AsyncClient())
        self.sleep = sleep or asyncio.sleep
        self.clock = clock
        # Separate from ``clock`` on purpose: ``clock`` drives dedup and is faked
        # wholesale in tests, while this one stamps hmac v2 signatures, which a
        # receiver checks against its own wall clock. Tests inject it as the
        # ``now`` seam of :func:`build_headers` to prove retries are re-signed.
        self.signing_clock = signing_clock
        self.max_body_bytes = max_body_bytes

    # -- accept (synchronous, runs before the 202) ---------------------------
    def is_duplicate(self, target: Target, event: CanonicalEvent) -> bool:
        """True when this target really *received* ``source+name+status`` recently.

        Keyed on delivery, not on attempt: a target that was skipped for a
        missing secret, or whose retries were exhausted, has an open window of
        exactly zero seconds — see :data:`app.db.WINDOW_OPENING_STATUSES`.
        """
        if target.dedup_window_s <= 0:
            return False
        last = self.db.last_delivered_ts(event.dedup_key(), target.id)
        if last is None:
            return False
        return (self.clock() - last) < target.dedup_window_s

    def accept(self, event: CanonicalEvent) -> Acceptance:
        """Persist the event and one delivery row per target.

        Returns before anything is sent. The event row exists even when every
        target suppresses or skips it — the audit log records what arrived, not
        just what was forwarded.
        """
        decisions: list[Decision] = []
        for target in self.config.enabled_targets():
            if self.is_duplicate(target, event):
                decisions.append(
                    Decision(target, SUPPRESSED, reason=f"within {target.dedup_window_s}s window")
                )
            elif target.auth != "none" and not target.has_secret():
                decisions.append(
                    Decision(
                        target,
                        SKIPPED,
                        reason=f"{target.secret_env_var} is not set in the environment",
                    )
                )
            else:
                decisions.append(Decision(target, PENDING))

        suppressed_all = bool(decisions) and all(d.status == SUPPRESSED for d in decisions)
        event_id = self.db.insert_event(
            source=event.source,
            name=event.name,
            status=event.status,
            severity=event.severity,
            message=event.message,
            event_time=event.time,
            dedup_key=event.dedup_key(),
            suppressed=suppressed_all,
            raw_headers=event.raw_headers,
            raw_body=event.raw_body,
            max_body_bytes=self.max_body_bytes,
            ts=self.clock(),
        )

        for decision in decisions:
            decision.delivery_id = self.db.insert_delivery(
                event_id, decision.target.id, status=decision.status
            )
            if decision.reason and decision.status != PENDING:
                self.db.update_delivery(decision.delivery_id, last_error=decision.reason)
                logger.info(
                    "event %d target %s %s: %s",
                    event_id,
                    decision.target.id,
                    decision.status,
                    decision.reason,
                )

        return Acceptance(event_id=event_id, decisions=decisions)

    # -- dispatch (asynchronous, runs after the 202) -------------------------
    async def dispatch(self, acceptance: Acceptance, event: CanonicalEvent) -> list[DeliveryResult]:
        """Deliver every queued target concurrently."""
        queued = acceptance.queued
        if not queued:
            return []
        async with self.client_factory() as client:
            results = await asyncio.gather(
                *(
                    self._deliver(client, d.target, d.delivery_id, acceptance.event_id, event)
                    for d in queued
                ),
                return_exceptions=True,
            )
        outcomes: list[DeliveryResult] = []
        for decision, result in zip(queued, results):
            if isinstance(result, BaseException):  # pragma: no cover - defensive
                logger.exception(
                    "target %s raised while delivering event %d",
                    decision.target.id,
                    acceptance.event_id,
                )
                self.db.update_delivery(
                    decision.delivery_id, status=FAILED, last_error=type(result).__name__
                )
                outcomes.append(
                    DeliveryResult(
                        target_id=decision.target.id,
                        delivery_id=decision.delivery_id,
                        status=FAILED,
                        error=type(result).__name__,
                    )
                )
            else:
                outcomes.append(result)
        return outcomes

    async def _deliver(
        self,
        client: httpx.AsyncClient,
        target: Target,
        delivery_id: int,
        event_id: int,
        event: CanonicalEvent,
    ) -> DeliveryResult:
        """One target: attempt, back off, repeat until delivered or spent."""
        body = encode_body(event.forward_payload(event_id))
        result = DeliveryResult(target_id=target.id, delivery_id=delivery_id, status=PENDING)

        for attempt in range(1, target.retry.attempts + 1):
            result.attempts = attempt
            try:
                headers = build_headers(target, body, now=self.signing_clock)
            except ConfigError as exc:
                # The secret vanished between accept and dispatch. Terminal:
                # retrying cannot conjure an env var.
                result.status, result.error = SKIPPED, str(exc)
                self.db.update_delivery(
                    delivery_id, status=SKIPPED, attempts=attempt, last_error=str(exc)
                )
                logger.warning("event %d target %s skipped: %s", event_id, target.id, exc)
                return result

            try:
                response = await client.request(
                    target.method,
                    target.url,
                    content=body,
                    headers=headers,
                    timeout=target.timeout_s,
                )
                result.status_code = response.status_code
                retryable = (
                    response.status_code >= 500 or response.status_code in RETRY_STATUS_CODES
                )
                if response.status_code < 400:
                    result.status, result.error = DELIVERED, None
                    self.db.update_delivery(
                        delivery_id,
                        status=DELIVERED,
                        attempts=attempt,
                        last_status_code=response.status_code,
                        clear_error=True,
                    )
                    logger.info(
                        "event %d delivered to %s in %d attempt(s) (HTTP %d)",
                        event_id,
                        target.id,
                        attempt,
                        response.status_code,
                    )
                    return result
                # Response bodies are never stored: a target may echo back the
                # very header we signed with.
                result.error = f"HTTP {response.status_code}"
            except httpx.HTTPError as exc:
                retryable = True
                result.status_code = None
                result.error = f"{type(exc).__name__}: {exc}"

            last_attempt = attempt >= target.retry.attempts
            status = PENDING if (retryable and not last_attempt) else FAILED
            self.db.update_delivery(
                delivery_id,
                status=status,
                attempts=attempt,
                last_status_code=result.status_code,
                last_error=result.error,
            )
            if not retryable or last_attempt:
                result.status = FAILED
                logger.warning(
                    "event %d target %s failed after %d attempt(s): %s",
                    event_id,
                    target.id,
                    attempt,
                    result.error,
                )
                return result

            delay = target.retry.delay_for(attempt)
            result.delays.append(delay)
            logger.info(
                "event %d target %s attempt %d/%d failed (%s), retrying in %.0fs",
                event_id,
                target.id,
                attempt,
                target.retry.attempts,
                result.error,
                delay,
            )
            await self.sleep(delay)

        result.status = FAILED  # pragma: no cover - loop always returns first
        return result

    # -- crash recovery ------------------------------------------------------
    async def drain_pending(self, limit: int = 500) -> list[DeliveryResult]:
        """Re-deliver rows left ``pending`` by a restart or a crash.

        Attempt counters restart from 1: the point is that the event is not
        lost, and a target that is still down will simply fail again.
        """
        rows = self.db.pending_deliveries(limit=limit)
        if not rows:
            return []
        logger.info("requeueing %d pending deliver(ies) from a previous run", len(rows))

        outcomes: list[DeliveryResult] = []
        async with self.client_factory() as client:
            for row in rows:
                try:
                    target = self.config.target(row["target_id"])
                except ConfigError as exc:
                    # The target was removed from config while the row was queued.
                    self.db.update_delivery(row["id"], status=SKIPPED, last_error=str(exc))
                    logger.warning("dropping queued delivery %d: %s", row["id"], exc)
                    continue
                event = CanonicalEvent(
                    source=row["source"],
                    name=row["name"],
                    status=row["status"],
                    severity=row["severity"],
                    message=row["message"] or "",
                    time=row["event_time"] or "",
                )
                outcomes.append(
                    await self._deliver(client, target, row["id"], row["event_id"], event)
                )
        return outcomes


# Process-wide instance used by the routes. Tests build their own (wired to a
# mock transport and a fake clock) and monkeypatch it onto the route modules.
forwarder = Forwarder(
    settings.config,
    db,
    client_factory=lambda: httpx.AsyncClient(timeout=settings.http_timeout_s),
    max_body_bytes=settings.max_body_bytes,
)
