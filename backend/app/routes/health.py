"""GET /health — the probe the compose healthcheck and a human both trust.

It answers ``503`` when the database cannot be read: a receiver that cannot
persist has already lost the next alert, and reporting "ok" would hide that
behind a green container.
"""

from __future__ import annotations

from fastapi import APIRouter, Response

from .. import __version__
from ..db import db
from ..forwarder import forwarder
from ..schemas import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse, responses={503: {"model": HealthResponse}})
def health(response: Response) -> HealthResponse:
    error = db.check()
    if error is not None:
        response.status_code = 503
    return HealthResponse(
        status="ok" if error is None else "degraded",
        db=error is None,
        db_error=error,
        version=__version__,
        targets=len(forwarder.config.enabled_targets()),
    )
