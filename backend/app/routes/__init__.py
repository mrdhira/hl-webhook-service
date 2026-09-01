"""API routers."""

from .alert import router as alert_router
from .events import router as events_router
from .health import router as health_router

__all__ = ["alert_router", "events_router", "health_router"]
