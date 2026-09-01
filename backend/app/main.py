"""FastAPI application for the hl-webhook-services receiver."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .config import settings
from .db import DatabaseUnwritable, db
from .forwarder import forwarder
from .routes import alert_router, events_router, health_router

logger = logging.getLogger("hl-webhook")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # Pre-flight before the first insert: a bind mount Docker created as root
    # is the classic first-run failure, and "unable to open database file" three
    # requests later is a much worse way to find out.
    try:
        db.ensure_writable()
        db.connect()
    except (DatabaseUnwritable, OSError, sqlite3.Error) as exc:
        logger.error("cannot open the events database at %s: %s", db.path, exc)
        raise
    logger.info("events database: %s (%d rows)", db.path, db.count_events())

    config = forwarder.config
    if config.source:
        logger.info("config: %s", config.source)
    else:
        logger.warning(
            "no config file found (looked for WEBHOOK_CONFIG / <repo>/config.yaml) — "
            "events will be accepted and persisted but forwarded nowhere"
        )
    for target in config.targets:
        # Logs the env var *name*, never its value.
        logger.info(
            "target %-24s %s auth=%s secret_env=%s attempts=%d dedup=%ds%s",
            target.id,
            target.url,
            target.auth,
            target.secret_env_var or "-",
            target.retry.attempts,
            target.dedup_window_s,
            "" if target.enabled else " [disabled]",
        )
    for target_id, env_var in config.missing_secret_envs().items():
        # A warning, not a crash: the receiver must keep persisting events even
        # when one target's credential has not been injected yet.
        logger.warning(
            "target %s cannot be delivered to: %s is not set in the environment",
            target_id,
            env_var,
        )

    # Anything left `pending` by a crash or a restart goes out now. Fired as a
    # task so a target that is still down does not hold up startup (and the
    # compose healthcheck).
    drain = asyncio.create_task(forwarder.drain_pending())

    yield

    drain.cancel()
    try:
        await drain
    except asyncio.CancelledError:
        pass
    except Exception:  # pragma: no cover - shutdown path
        logger.exception("requeue of pending deliveries failed")
    db.close()


def create_app() -> FastAPI:
    app = FastAPI(
        title="hl-webhook-services",
        version=__version__,
        summary="Inbound webhook receiver: normalize, sign and forward homelab alerts",
        lifespan=lifespan,
    )

    app.include_router(health_router)
    app.include_router(alert_router)
    app.include_router(events_router)

    return app


app = create_app()


def main() -> None:
    """Entry point for ``python -m app.main``."""
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=settings.host,
        port=settings.port,
        workers=1,  # the retry queue is in-process; a second worker would double-send
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
