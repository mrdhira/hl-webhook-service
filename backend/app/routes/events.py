"""GET /events and GET /events/{id} — the audit trail.

Reverse diagnostics for "did that alert actually get through?". Rows carry
target *ids* and delivery state, never credentials: the stored ``raw_headers``
were redacted on the way in (:func:`app.normalize.redact_headers`).
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ..db import db
from ..schemas import DeliveryRow, EventDetail, EventRow, EventsResponse

router = APIRouter(tags=["events"])


@router.get("/events", response_model=EventsResponse)
def list_events(
    limit: int = Query(50, ge=1, le=1000, description="Max rows, newest first"),
    source: str | None = Query(None, description="Filter by sender"),
    status: str | None = Query(None, description="Filter by normalized status"),
) -> EventsResponse:
    rows = db.recent_events(limit=limit, source=source, status=status)
    return EventsResponse(count=len(rows), events=[EventRow(**row) for row in rows])


@router.get("/events/{event_id}", response_model=EventDetail)
def get_event(event_id: int) -> EventDetail:
    row = db.get_event(event_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"no event with id {event_id}")
    deliveries = [
        DeliveryRow(
            id=d["id"],
            target_id=d["target_id"],
            status=d["status"],
            attempts=d["attempts"],
            last_status_code=d["last_status_code"],
            last_error=d["last_error"],
            created_ts=d["created_ts"],
            updated_ts=d["updated_ts"],
        )
        for d in row.pop("deliveries", [])
    ]
    return EventDetail(**row, deliveries=deliveries)
