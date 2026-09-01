"""POST /alert — accept, normalize, persist, then forward.

The handler is deliberately short and the ordering is the whole point: persist
first, answer ``202``, forward afterwards. A sender that gets a 202 knows the
event is durable; it never waits on a target's latency, and a target that is
down cannot make Uptime Kuma think the receiver is broken.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request

from ..forwarder import forwarder
from ..normalize import normalize
from ..schemas import AlertAck

router = APIRouter(tags=["alert"])

logger = logging.getLogger("hl-webhook.alert")

MAX_BODY_BYTES = 1_048_576  # 1 MiB; no monitoring webhook is anywhere near this


async def _read_body(request: Request) -> Any:
    """Parse the inbound body as JSON, tolerating senders that don't send it.

    The size cap is enforced *before* the body is buffered — first against the
    declared ``Content-Length``, then against the bytes as they stream in — so a
    hostile or broken sender cannot make a 256 MB container buffer its way to an
    OOM kill. A chunked upload with no Content-Length is caught by the second
    check as soon as it crosses the limit, not after it has all arrived.

    A non-JSON body is not rejected: it is handed to the normalizer as a plain
    string so a misconfigured sender still leaves an audit trail instead of a
    silent 4xx nobody reads.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > MAX_BODY_BYTES:
                raise HTTPException(status_code=413, detail="request body too large")
        except ValueError:
            # A junk Content-Length is not fatal; the streaming check below is
            # the one that actually protects memory.
            pass

    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="request body too large")
        chunks.append(chunk)

    raw = b"".join(chunks)
    if not raw:
        raise HTTPException(status_code=400, detail="empty request body")
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return raw.decode("utf-8", errors="replace")


@router.post("/alert", status_code=202, response_model=AlertAck)
async def alert(
    request: Request,
    background: BackgroundTasks,
    source: str | None = Query(
        None, description="Sender id; sniffed from the body when omitted"
    ),
) -> AlertAck:
    body = await _read_body(request)
    event = normalize(body, source, headers=dict(request.headers))

    config = forwarder.config
    if not config.accepts(request.url.path, event.source):
        route = config.route(request.url.path)
        accepted = route.accept if route else config.allowed_sources_global
        raise HTTPException(
            status_code=400,
            detail=f"source '{event.source}' is not accepted on {request.url.path}; "
            f"accepted sources are {accepted}",
        )

    # Durable before the ack: the event and its per-target queue rows are
    # committed here, so a crash on the next line still delivers on restart.
    acceptance = forwarder.accept(event)
    logger.info(
        "event %d accepted: %s/%s %s (%s)",
        acceptance.event_id,
        event.source,
        event.name,
        event.status,
        event.severity,
    )

    # Runs after the response is flushed — this is the ack-fast path.
    background.add_task(forwarder.dispatch, acceptance, event)

    return AlertAck(
        event_id=acceptance.event_id,
        source=event.source,
        name=event.name,
        status=event.status,
        severity=event.severity,
        targets=[d.target.id for d in acceptance.queued],
        suppressed=[d.target.id for d in acceptance.suppressed],
    )
