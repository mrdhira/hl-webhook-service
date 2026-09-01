"""Pydantic models for the API and for the canonical event shape."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class CanonicalEvent(BaseModel):
    """One alert, normalized. Every sender is mapped onto this shape so that
    every target sees the same fields regardless of who fired the alert.

    ``raw_headers`` / ``raw_body`` are audit-only: they are persisted (redacted)
    and returned by ``GET /events/{id}``, but they are **not** part of the body
    forwarded to targets — see :meth:`forward_payload`.
    """

    source: str = Field(description="uptime-kuma | beszel | test | ...")
    name: str = Field(description="Service / host / monitor the alert is about")
    status: str = Field(description="up | down | unknown")
    message: str = Field(default="", description="Human-readable summary")
    severity: str = Field(default="info", description="info | warning | critical")
    time: str = Field(description="ISO-8601 timestamp, UTC")
    raw_headers: dict[str, str] | None = Field(
        default=None, description="Inbound headers, secrets redacted; audit only"
    )
    raw_body: Any | None = Field(default=None, description="Inbound body; audit only")

    def dedup_key(self) -> str:
        """Identity used by the quiet window: source + name + status."""
        return f"{self.source}|{self.name}|{self.status}"

    def forward_payload(self, event_id: int | None = None) -> dict[str, Any]:
        """Body sent to targets: canonical fields only, no inbound headers."""
        payload: dict[str, Any] = {
            "source": self.source,
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "severity": self.severity,
            "time": self.time,
        }
        if event_id is not None:
            payload["event_id"] = event_id
        return payload


class AlertAck(BaseModel):
    """202 body for ``POST /alert`` — the event is durable, delivery is not yet."""

    accepted: bool = True
    event_id: int
    source: str
    name: str
    status: str
    severity: str
    targets: list[str] = Field(
        default_factory=list, description="Target ids this event was queued for"
    )
    suppressed: list[str] = Field(
        default_factory=list, description="Target ids that suppressed it as a duplicate"
    )


class HealthResponse(BaseModel):
    status: str = Field(default="ok", description="ok | degraded")
    db: bool = Field(description="True when the SQLite file is open and queryable")
    db_error: str | None = Field(
        default=None, description="Why the database probe failed, when it did"
    )
    version: str
    targets: int = Field(default=0, description="Number of enabled targets")


class DeliveryRow(BaseModel):
    """Per-target delivery state for one event. Never carries a credential."""

    id: int
    target_id: str
    status: str = Field(description="pending | delivered | failed | suppressed | skipped")
    attempts: int = 0
    last_status_code: int | None = None
    last_error: str | None = None
    created_ts: float
    updated_ts: float


class EventRow(BaseModel):
    """One persisted row of the ``events`` table (list view, no raw payloads)."""

    id: int
    ts: float
    source: str
    name: str
    status: str
    severity: str
    message: str | None = None
    event_time: str | None = None
    dedup_key: str | None = None
    suppressed: bool = False


class EventsResponse(BaseModel):
    count: int
    events: list[EventRow]


class EventDetail(EventRow):
    """One event plus its per-target delivery status and audit payloads."""

    raw_headers: dict[str, str] | None = None
    raw_body: Any | None = None
    deliveries: list[DeliveryRow] = Field(default_factory=list)
